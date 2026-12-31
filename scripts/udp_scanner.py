#!/usr/bin/env python3
"""
VPNGS Centralized Cloud UDP Scanner
-----------------------------------
Fetches raw VPN subscription feeds (matching FlareVpn/Services/SubscriptionService.cs),
parses proxy URIs + Clash YAML, resolves domains & deduplicates by IP:Port,
runs a fast async TCP pre-filter, then verifies real UDP relay support
(STUN warmup + 3 RTT samples + 10-packet UDP burst) through sing-box / Xray.

Outputs `servers-udp.json` containing ONLY UDP-verified servers and uploads
directly to Cloud Firestore (`vpngs/udp_servers`, automatically chunked into
generation-scoped `vpngs/udp_servers_g_<generation>_chunk_N` documents if the
payload exceeds 850 KB) via REST API using the `FIREBASE_SERVICE_ACCOUNT`
secret. Never writes secrets to disk or logs.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import concurrent.futures
import hashlib
import ipaddress
import json
import math
import os
import random
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import parse_qs, unquote, urlencode, urlsplit

import requests
import yaml

# ---------------------------------------------------------------------------
# Sources — mirrored directly from FlareVpn/Services/SubscriptionService.cs
# ---------------------------------------------------------------------------
FASTEST_MIRRORS = [
    "https://vless.svinakraft.workers.dev/fastest.txt",
]

TOP500_MIRRORS = [
    "https://vless.svinakraft.workers.dev/Top500.txt",
]

TARGETED_COUNTRIES: List[Tuple[str, str]] = [
    ("US", "USA"), ("JP", "Japan"), ("SG", "Singapore"), ("NL", "Netherlands"),
    ("CA", "Canada"), ("HK", "Hong Kong"), ("KR", "South Korea"), ("FR", "France"),
    ("DE", "Germany"), ("GB", "United Kingdom"), ("CH", "Switzerland"), ("PL", "Poland"),
    ("AE", "UAE"), ("IT", "Italy"), ("ES", "Spain"), ("AU", "Australia"),
    ("TR", "Turkey"), ("FI", "Finland"), ("SE", "Sweden"), ("IN", "India"),
    ("MX", "Mexico"), ("RO", "Romania"), ("AT", "Austria"), ("DK", "Denmark"),
    ("EE", "Estonia"), ("IL", "Israel"), ("ZA", "South Africa"),
]

AU1RXX_BY_COUNTRY_TEMPLATE = [
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/by-country/v2ray-base64-{code}.txt",
    "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/by-country/v2ray-base64-{code}.txt",
    "https://gh-proxy.com/https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/by-country/v2ray-base64-{code}.txt",
]

CNT_CAFE_MIRRORS = [
    "https://raw.githubusercontent.com/CNT-Cafe/Public-Configs/main/%E2%9C%A7%20Public%20Configs",
    "https://cdn.jsdelivr.net/gh/CNT-Cafe/Public-Configs@main/%E2%9C%A7%20Public%20Configs",
    "https://gh-proxy.com/https://raw.githubusercontent.com/CNT-Cafe/Public-Configs/main/%E2%9C%A7%20Public%20Configs",
]

V2GO_VLESS_MIRRORS = [
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Protocol/vless.txt",
    "https://cdn.jsdelivr.net/gh/Danialsamadi/v2go@main/Splitted-By-Protocol/vless.txt",
    "https://gh-proxy.com/https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Protocol/vless.txt",
]

V2GO_ALL_MIRRORS = [
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/AllConfigsSub.txt",
    "https://cdn.jsdelivr.net/gh/Danialsamadi/v2go@main/AllConfigsSub.txt",
    "https://gh-proxy.com/https://raw.githubusercontent.com/Danialsamadi/v2go/main/AllConfigsSub.txt",
]

EPRO_MIRRORS = [
    "https://raw.githubusercontent.com/mehrtat/vless-collector/main/vless.txt",
    "https://cdn.jsdelivr.net/gh/mehrtat/vless-collector@main/vless.txt",
    "https://gh-proxy.com/https://raw.githubusercontent.com/mehrtat/vless-collector/main/vless.txt",
]

CLASH_YAML_MIRRORS = [
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/clash.yaml",
    "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/clash.yaml",
    "https://gh-proxy.com/https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/clash.yaml",
]

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) VPNGS-CloudScanner/1.0"
STUN_HOST = "stun.l.google.com"
STUN_PORT = 19302
STUN_ALT_HOST = "stun.cloudflare.com"
STUN_ALT_PORT = 3478
MIN_BURST_SPEED_MBPS = 0.5
MAX_CANDIDATES_PER_COUNTRY = 150
BURST_SPEED_BYTES = 512 * 1024
BURST_SPEED_TIMEOUT_S = 10.0
HISTORY_WINDOW = 12
HISTORY_SCORE_FULL_STREAK = HISTORY_WINDOW
HISTORY_MAX_ENTRIES = 2000
HISTORY_MAX_DOC_BYTES = 800 * 1024
HISTORY_DOC_SUFFIX = "_history"
WATCH_GRACE_HOURS = 3.0
WATCH_MAX_SERVERS = 15
WATCH_MAX_RATIO = 0.05
# Independent connectivity/TLS/speed targets (Cloudflare is not a single point of failure).
HTTP_CONNECTIVITY_TARGETS = [
    ("connectivitycheck.gstatic.com", "/generate_204", "https"),
    ("cp.cloudflare.com", "/generate_204", "https"),
    ("www.msftconnecttest.com", "/connecttest.txt", "https"),
]
TLS_CHECK_HOSTS = [
    "www.google.com",
    "www.cloudflare.com",
    "www.microsoft.com",
]
SPEED_TARGETS = [
    {"host": "speed.cloudflare.com", "port": 443, "path": f"/__down?bytes={BURST_SPEED_BYTES}", "tls": True},
    {"host": "proof.ovh.net", "port": 443, "path": "/files/1Mb.dat", "tls": True},
]
EXIT_INFO_PROVIDERS = [
    ("cloudflare_trace", "www.cloudflare.com", "/cdn-cgi/trace", "https", 5.0),
    ("ip-api", "ip-api.com", "/json/?fields=status,countryCode,country,query", "http", 4.0),
    ("ipwho.is", "ipwho.is", "/json/", "https", 4.0),
    ("ipinfo.io", "ipinfo.io", "/json", "https", 4.0),
]
FAKE_PROXY_REASON = "fake_proxy_exit_ip"
INFRA_FAILURE_STAGES = {"engine_start_failed", "engine_unavailable", "config_invalid"}
WATCH_TRANSIENT_FAILURES = {"http_failed", "dns_failed", "tls_failed", "speed_too_low", "post_checks_failed"}
CONTRACT_VERSION = "1"
CANONICAL_ID_HEX_LENGTH = 24
HEALTH_GATE_MIN_PREVIOUS_LIST = 20
HEALTH_GATE_MIN_RETAINED_RATIO = 0.30
HEALTH_GATE_SAFE_FLOOR_MIN_PREVIOUS = 50
HEALTH_GATE_SAFE_FLOOR_PASSED = 10
ENGINE_FAILURE_MIN_ATTEMPTS = 10
ENGINE_FAILURE_RATE_THRESHOLD = 0.20
KEEP_GENERATIONS = 2
STUN_SAMPLE_COUNT = 6
STUN_MIN_SAMPLES = 4
UDP_BURST_COUNT = 20
UDP_BURST_MAX_LOSS_PERCENT = 5.0
UNSTABLE_JITTER_MS = 50.0
UNSTABLE_AVG_JITTER_MS = 25.0
REVERIFY_PAUSE_S = 1.2
REVERIFY_PROBES = 3
REVERIFY_MIN_OK = 2

UDP_TRANSPORT_PROTOCOLS = {"hysteria2", "tuic", "wireguard"}

# Diagnostic only: countries closest to Egypt / Europe that must survive the scan.
# These lists never affect pass/fail decisions or the published output.
KEY_EUROPE_COUNTRIES = [
    "FR", "IT", "DE", "GB", "NL", "TR", "RO", "PL", "ES", "CH", "AT", "SE", "FI", "AE", "US",
]
FAILURE_STAGE_ORDER = [
    "stun_failed", "probe_exception", "engine_start_failed", "engine_unavailable", "config_invalid",
    "http_failed", "dns_failed", "tls_failed", "speed_too_low", "fake_proxy_exit_ip",
    "post_checks_failed", "quality_exception", "unknown_failure", "future_exception",
]

COUNTRY_NAMES = {code.lower(): name for code, name in TARGETED_COUNTRIES}
COUNTRY_NAMES.update({
    "uk": "United Kingdom", "ru": "Russia", "ua": "Ukraine", "br": "Brazil",
    "ar": "Argentina", "tw": "Taiwan", "vn": "Vietnam", "th": "Thailand",
    "my": "Malaysia", "ph": "Philippines", "id": "Indonesia", "cn": "China",
    "no": "Norway", "cz": "Czechia", "hu": "Hungary", "bg": "Bulgaria",
    "gr": "Greece", "pt": "Portugal", "ie": "Ireland", "be": "Belgium",
    "lu": "Luxembourg", "lt": "Lithuania", "lv": "Latvia", "sk": "Slovakia",
    "si": "Slovenia", "hr": "Croatia", "rs": "Serbia", "eg": "Egypt",
    "sa": "Saudi Arabia", "qa": "Qatar", "kw": "Kuwait", "bh": "Bahrain",
    "om": "Oman", "jo": "Jordan", "nz": "New Zealand", "cl": "Chile",
    "co": "Colombia", "pe": "Peru", "kz": "Kazakhstan", "ir": "Iran",
})

FLAG_RE = re.compile(r"([\U0001F1E6-\U0001F1FF]{2})")
INVALID_HOST_RE = re.compile(
    r"^(?:localhost|example\.com|example\.org|invalid|test|local|home\.arpa|127\.\d+\.\d+\.\d+|0\.0\.0\.0)$",
    re.IGNORECASE,
)


@dataclass
class ServerEntry:
    protocol: str
    host: str
    port: int
    raw_link: str
    source: str = "FlareFeed"
    source_label: str = ""
    remark: str = ""
    country: str = ""
    country_code: str = ""
    params: Dict[str, str] = field(default_factory=dict)
    resolved_ip: str = ""
    resolved_ips: List[str] = field(default_factory=list)
    connect_ip: str = ""
    tcp_latency_ms: Optional[float] = None
    udp_passed: bool = False
    udp_latency_ms: Optional[float] = None
    udp_jitter_ms: Optional[float] = None
    udp_max_jitter_ms: Optional[float] = None
    udp_loss_percent: Optional[float] = None
    udp_samples: int = 0
    burst_sent: int = 0
    burst_received: int = 0
    reverify_ok: int = 0
    unstable: bool = False
    exit_ip: str = ""
    exit_country_code: str = ""
    same_exit_ip: bool = False
    exit_country: str = ""
    http_status: Optional[int] = None
    http_ttfb_ms: Optional[float] = None
    tls_ms: Optional[float] = None
    dns_ms: Optional[float] = None
    bufferbloat_ms: Optional[float] = None
    nat_type: str = "unknown"
    speed_mbps: Optional[float] = None
    streak: int = 1
    history_score: float = 0.0
    runs_seen: int = 1
    uptime_percent: float = 100.0
    first_seen: str = ""
    last_seen: str = ""
    last_success: str = ""
    services: Dict[str, Any] = field(default_factory=dict)
    failure_stage: str = ""

    @property
    def is_cloudflare(self) -> bool:
        c = self.country.lower()
        r = self.remark.lower()
        h = self.host.lower()
        return c == "cloudflare" or "cloudflare" in r or "cloudflare" in h

    @property
    def canonical_config(self) -> str:
        return canonical_config_string(self.protocol, self.host, self.port, self.params)

    @property
    def config_hash(self) -> str:
        return hashlib.sha256(self.canonical_config.encode("utf-8")).hexdigest()

    @property
    def stable_id(self) -> str:
        return self.config_hash[:CANONICAL_ID_HEX_LENGTH]

    @property
    def legacy_id(self) -> str:
        # Old scanner IDs were derived from the raw link (including the remark).
        # Kept only as a read-side fallback so existing history survives the migration.
        return hashlib.sha256(self.raw_link.encode("utf-8", errors="ignore")).hexdigest()[:16]

    @property
    def requires_xray(self) -> bool:
        if self.protocol == "ssr":
            return True
        t = (self.params.get("type") or self.params.get("net") or "").lower()
        return t == "xhttp"


def canonical_protocol(protocol: str) -> str:
    p = (protocol or "").strip().lower()
    return {
        "ss": "shadowsocks",
        "ssr": "shadowsocksr",
        "hy2": "hysteria2",
        "wg": "wireguard",
        "socks": "socks5",
    }.get(p, p)


def canonical_config_string(protocol: str, host: str, port: int, params: Dict[str, str]) -> str:
    """Shared canonical form with SubscriptionService.cs.

    Fragments/remarks, feed source and display country are intentionally excluded.
    Every protocol-specific semantic field is normalized to one canonical name and
    value so Python and C# produce the exact same ID/config hash for the same node.
    """
    proto = canonical_protocol(protocol)
    raw: Dict[str, str] = {}
    for key, value in (params or {}).items():
        k = str(key).strip().lower()
        if not k:
            continue
        raw[k] = "" if value is None else str(value)

    p = dict(raw)
    if proto == "vless":
        uuid = p.get("uuid", "")
        if ":" in uuid:
            user, password = uuid.split(":", 1)
            p["uuid"] = user
            p.setdefault("password", password)
    elif proto == "trojan":
        password = p.get("password", "")
        if ":" in password:
            password = password.split(":", 1)[1]
        p["password"] = password
    elif proto == "hysteria2":
        userinfo = p.pop("userinfo", "")
        if userinfo:
            password = userinfo.split(":", 1)[1] if ":" in userinfo else userinfo
            p.setdefault("password", password)
        if "password" not in p:
            p["password"] = ""
    elif proto == "tuic":
        userinfo = p.pop("userinfo", "")
        if userinfo:
            if ":" in userinfo:
                user, password = userinfo.split(":", 1)
                p.setdefault("uuid", user)
                p.setdefault("password", password)
            else:
                p.setdefault("uuid", userinfo)
                p.setdefault("password", "")
        p.setdefault("uuid", "")
        p.setdefault("password", "")
    elif proto == "vmess":
        security = p.get("security", "") or p.get("scy", "") or "auto"
        p.pop("scy", None)
        p["uuid"] = p.get("uuid", "")
        p["aid"] = p.get("aid", "") or "0"
        p["security"] = security
        p["net"] = p.get("net", "") or "tcp"
        for key in ("type", "host", "path", "tls", "sni", "fp", "alpn"):
            p[key] = p.get(key, "")
    elif proto == "shadowsocks":
        p.setdefault("method", "")
        p.setdefault("password", "")
        if not p.get("plugin"):
            p.pop("plugin", None)
    elif proto == "socks5":
        for key in ("username", "password"):
            if not p.get(key):
                p.pop(key, None)

    param_text = "\n".join(f"{key}={p[key]}" for key in sorted(p.keys()))
    return f"{proto}\n{host.strip().rstrip('.').lower()}\n{int(port)}\n{param_text}"


def evaluate_health_gate(
    previous_count: int,
    current_count: int,
    attempted: int,
    engine_failures: int,
    force_publish: bool = False,
) -> Tuple[bool, List[str]]:
    """Return (allowed, reasons). Blocks publishing only on clearly abnormal runs."""
    if force_publish:
        return True, []
    reasons: List[str] = []
    if previous_count >= HEALTH_GATE_MIN_PREVIOUS_LIST:
        minimum = max(1, math.ceil(previous_count * HEALTH_GATE_MIN_RETAINED_RATIO))
        if current_count < minimum:
            reasons.append(
                f"passed count {current_count} is below 30% of previous published list "
                f"({previous_count}; minimum {minimum})"
            )
    if previous_count >= HEALTH_GATE_SAFE_FLOOR_MIN_PREVIOUS and current_count < HEALTH_GATE_SAFE_FLOOR_PASSED:
        reasons.append(
            f"passed count {current_count} is below the safe floor of "
            f"{HEALTH_GATE_SAFE_FLOOR_PASSED} with a large previous list ({previous_count})"
        )
    if attempted >= ENGINE_FAILURE_MIN_ATTEMPTS:
        rate = engine_failures / max(1, attempted)
        if rate >= ENGINE_FAILURE_RATE_THRESHOLD:
            reasons.append(
                f"probe engine startup failures {engine_failures}/{attempted} "
                f"({rate * 100:.1f}%) >= {ENGINE_FAILURE_RATE_THRESHOLD * 100:.0f}%"
            )
    return len(reasons) == 0, reasons


def _entry_country_code(entry: ServerEntry) -> str:
    return (entry.country_code or "").strip().upper() or "??"


def format_country_distribution(entries: Sequence[ServerEntry], stage: str) -> str:
    """One diagnostic line: counts for key Europe/Egypt-near countries plus
    the top 10 countries in the given list. Used to see where FR/IT drop."""
    counts: Dict[str, int] = {}
    for entry in entries:
        code = _entry_country_code(entry)
        counts[code] = counts.get(code, 0) + 1
    key_part = " ".join(f"{code}={counts.get(code, 0)}" for code in KEY_EUROPE_COUNTRIES)
    top = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:10]
    top_part = " ".join(f"{code}={count}" for code, count in top) or "none"
    return f"[Countries][{stage}] total={len(entries)} | key: {key_part} | top10: {top_part}"


def format_failure_stages(
    entries: Sequence[ServerEntry], label: str = "all", country_code: Optional[str] = None
) -> str:
    """One diagnostic line with the count of every non-passed candidate per
    failure_stage. Optionally filtered to one country code (e.g. FR)."""
    wanted = (country_code or "").strip().upper()
    selected = [s for s in entries if not wanted or _entry_country_code(s) == wanted]
    if wanted and not selected:
        return f"[Stats] Failure stages ({label}): no {wanted} candidates."
    stages: Dict[str, int] = {}
    not_passed = 0
    for entry in selected:
        stage = (entry.failure_stage or "unknown_failure").strip() or "unknown_failure"
        if stage == "passed":
            continue
        not_passed += 1
        stages[stage] = stages.get(stage, 0) + 1
    known = [f"{name}={stages.get(name, 0)}" for name in FAILURE_STAGE_ORDER]
    extra = [f"{name}={count}" for name, count in sorted(stages.items()) if name not in FAILURE_STAGE_ORDER]
    detail = " ".join(known + extra)
    return f"[Stats] Failure stages ({label}, not_passed={not_passed}/{len(selected)}): {detail}"


# ---------------------------------------------------------------------------
# Helpers: Base64, IP/Domain validation, Country extraction
# ---------------------------------------------------------------------------
def try_b64_decode(raw: str) -> Optional[str]:
    clean = re.sub(r"\s+", "", raw.strip())
    if not clean:
        return None
    pad = (-len(clean)) % 4
    if pad:
        clean += "=" * pad
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded = decoder(clean).decode("utf-8", errors="strict")
            if decoded:
                return decoded
        except Exception:
            continue
    return None


def is_public_ip(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
        return not (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        return False


def is_valid_host_syntax(host: str) -> bool:
    h = host.strip().strip("[]").lower()
    if not h or len(h) > 253 or " " in h:
        return False
    if INVALID_HOST_RE.match(h):
        return False
    try:
        ipaddress.ip_address(h)
        return is_public_ip(h)
    except ValueError:
        pass
    if "." not in h or h.startswith(".") or h.endswith("."):
        return False
    labels = h.split(".")
    for label in labels:
        if not label or len(label) > 63:
            return False
        if not re.match(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$", label):
            return False
    if labels[-1].isdigit():
        return False
    return True


def flag_emoji_to_cc(text: str) -> str:
    m = FLAG_RE.search(text or "")
    if not m:
        return ""
    pair = m.group(1)
    c1 = ord(pair[0]) - 0x1F1E6 + ord("A")
    c2 = ord(pair[1]) - 0x1F1E6 + ord("A")
    if 65 <= c1 <= 90 and 65 <= c2 <= 90:
        return (chr(c1) + chr(c2)).lower()
    return ""


def infer_country(remark: str, known_name: str, known_code: str) -> Tuple[str, str]:
    if known_code:
        cc = known_code.lower()
        name = known_name or COUNTRY_NAMES.get(cc, cc.upper())
        return name, cc
    cc = flag_emoji_to_cc(remark)
    if cc:
        return COUNTRY_NAMES.get(cc, cc.upper()), cc
    low = (remark or "").lower()
    for code, name in COUNTRY_NAMES.items():
        if re.search(rf"\b{re.escape(name.lower())}\b", low):
            return name, code
    return "", ""


# ---------------------------------------------------------------------------
# Fetching raw subscription feeds
# ---------------------------------------------------------------------------
def http_get_text(url: str, timeout: int = 22) -> Optional[str]:
    try:
        r = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=timeout)
        if r.status_code == 200 and r.text.strip():
            return r.text
    except Exception:
        pass
    return None


def fetch_first_mirror(mirrors: Sequence[str], label: str, timeout: int = 22) -> Optional[str]:
    for url in mirrors:
        text = http_get_text(url, timeout=timeout)
        if text:
            print(f"[Fetch] OK {label}: {url} ({len(text)} chars)")
            return text
    print(f"[Fetch][WARN] All mirrors failed for {label}")
    return None


def decode_subscription_body(raw: str) -> Optional[str]:
    clean = raw.strip()
    if not clean:
        return None
    if "://" in clean and not clean.startswith("proxies:"):
        return clean
    decoded = try_b64_decode(clean)
    if decoded:
        if "://" in decoded:
            return decoded
        clash = convert_clash_yaml_to_links(decoded)
        if clash:
            return clash
    clash = convert_clash_yaml_to_links(clean)
    if clash:
        return clash
    return clean if "://" in clean else None


def convert_clash_yaml_to_links(raw_yaml: str) -> Optional[str]:
    if "proxies:" not in raw_yaml:
        return None
    try:
        data = yaml.safe_load(raw_yaml)
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    proxies = data.get("proxies")
    if not isinstance(proxies, list):
        return None

    links: List[str] = []
    for p in proxies:
        if not isinstance(p, dict):
            continue
        ptype = str(p.get("type", "")).lower()
        host = str(p.get("server", "")).strip()
        port = p.get("port")
        name = str(p.get("name", "")).strip()
        if not host or not port:
            continue
        try:
            port_i = int(port)
        except Exception:
            continue
        frag = f"#{name}" if name else ""
        try:
            if ptype == "vless" and p.get("uuid"):
                q: Dict[str, str] = {"type": str(p.get("network", "tcp"))}
                if p.get("tls"):
                    ro = p.get("reality-opts") or {}
                    if isinstance(ro, dict) and ro.get("public-key"):
                        q["security"] = "reality"
                        q["pbk"] = str(ro.get("public-key"))
                        if ro.get("short-id"):
                            q["sid"] = str(ro.get("short-id"))
                    else:
                        q["security"] = "tls"
                if p.get("servername"):
                    q["sni"] = str(p["servername"])
                if p.get("flow"):
                    q["flow"] = str(p["flow"])
                if p.get("client-fingerprint"):
                    q["fp"] = str(p["client-fingerprint"])
                ws = p.get("ws-opts") or {}
                if isinstance(ws, dict) and ws.get("path"):
                    q["path"] = str(ws["path"])
                    hdr = ws.get("headers") or {}
                    if isinstance(hdr, dict) and hdr.get("Host"):
                        q["host"] = str(hdr["Host"])
                links.append(f"vless://{p['uuid']}@{host}:{port_i}?{urlencode(q)}{frag}")
            elif ptype == "vmess" and p.get("uuid"):
                ws = p.get("ws-opts") or {}
                hdr = ws.get("headers") or {} if isinstance(ws, dict) else {}
                obj = {
                    "v": "2",
                    "ps": name,
                    "add": host,
                    "port": str(port_i),
                    "id": str(p["uuid"]),
                    "aid": str(p.get("alterId", 0)),
                    "scy": str(p.get("cipher", "auto")),
                    "net": str(p.get("network", "tcp")),
                    "tls": "tls" if p.get("tls") else "",
                    "sni": str(p.get("servername", "")),
                    "path": str(ws.get("path", "") if isinstance(ws, dict) else ""),
                    "host": str(hdr.get("Host", "") if isinstance(hdr, dict) else ""),
                }
                b64 = base64.b64encode(json.dumps(obj, separators=(",", ":")).encode("utf-8")).decode("ascii")
                links.append(f"vmess://{b64}")
            elif ptype == "trojan" and p.get("password"):
                q = {"type": str(p.get("network", "tcp"))}
                if p.get("sni"):
                    q["sni"] = str(p["sni"])
                if p.get("skip-cert-verify"):
                    q["allowInsecure"] = "1"
                links.append(f"trojan://{p['password']}@{host}:{port_i}?{urlencode(q)}{frag}")
            elif ptype in ("hysteria2", "hy2") and p.get("password"):
                q = {}
                if p.get("sni"):
                    q["sni"] = str(p["sni"])
                if p.get("skip-cert-verify"):
                    q["insecure"] = "1"
                qs = f"?{urlencode(q)}" if q else ""
                links.append(f"hysteria2://{p['password']}@{host}:{port_i}{qs}{frag}")
            elif ptype == "ss" and p.get("cipher") and p.get("password"):
                cred = base64.urlsafe_b64encode(f"{p['cipher']}:{p['password']}".encode("utf-8")).decode("ascii").rstrip("=")
                links.append(f"ss://{cred}@{host}:{port_i}{frag}")
        except Exception:
            continue
    return "\n".join(links) if links else None


def fetch_au1rxx_by_country() -> str:
    def _one(cc_name: Tuple[str, str]) -> Tuple[str, str, Optional[str]]:
        code, name = cc_name
        urls = [tpl.format(code=code) for tpl in AU1RXX_BY_COUNTRY_TEMPLATE]
        for url in urls:
            raw = http_get_text(url, timeout=18)
            if not raw:
                continue
            decoded = try_b64_decode(raw)
            if decoded and "://" in decoded:
                return code, name, decoded
        return code, name, None

    parts: List[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        for code, name, text in ex.map(_one, TARGETED_COUNTRIES):
            if text:
                parts.append(f"# COUNTRY: {code}|{name}\n{text.strip()}")
    if parts:
        print(f"[Fetch] OK Au1rxx by-country: {len(parts)}/{len(TARGETED_COUNTRIES)} countries")
    else:
        print("[Fetch][WARN] Au1rxx by-country returned no feeds")
    return "\n".join(parts)


def fetch_all_sources() -> str:
    chunks: List[str] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        fut_fast = ex.submit(fetch_first_mirror, FASTEST_MIRRORS, "VPNGS 1 fastest")
        fut_top = ex.submit(fetch_first_mirror, TOP500_MIRRORS, "VPNGS 1 Top500")
        fut_au1rxx = ex.submit(fetch_au1rxx_by_country)
        fut_cnt = ex.submit(fetch_first_mirror, CNT_CAFE_MIRRORS, "VPNGS 3 CNTCafe", 30)
        fut_v2go_vless = ex.submit(fetch_first_mirror, V2GO_VLESS_MIRRORS, "VPNGS 4 v2go-vless", 30)
        fut_v2go_all = ex.submit(fetch_first_mirror, V2GO_ALL_MIRRORS, "VPNGS 4 v2go-all", 30)
        fut_epro = ex.submit(fetch_first_mirror, EPRO_MIRRORS, "VPNGS 5 mehrtat", 30)
        fut_clash = ex.submit(fetch_first_mirror, CLASH_YAML_MIRRORS, "ClashYaml", 30)

        flare_body = "\n".join(x.strip() for x in (fut_fast.result(), fut_top.result()) if x)
        if flare_body:
            chunks.append(f"# SOURCE: FlareFeed\n{flare_body}")

        au1rxx_body = fut_au1rxx.result()
        if au1rxx_body:
            chunks.append(f"# SOURCE: Au1rxx\n{au1rxx_body}")

        clash_raw = fut_clash.result()
        if clash_raw:
            clash_links = decode_subscription_body(clash_raw)
            if clash_links:
                chunks.append(f"# SOURCE: FlareFeed\n{clash_links.strip()}")

        cnt_raw = fut_cnt.result()
        if cnt_raw:
            cnt_dec = decode_subscription_body(cnt_raw)
            if cnt_dec:
                chunks.append(f"# SOURCE: CNTCafe\n{cnt_dec.strip()}")

        v2_seen: Set[str] = set()
        v2_lines: List[str] = []
        for raw in (fut_v2go_vless.result(), fut_v2go_all.result()):
            if not raw:
                continue
            dec = decode_subscription_body(raw)
            if not dec:
                continue
            for line in dec.splitlines():
                line = line.strip()
                if line and not line.startswith("#") and "://" in line and line not in v2_seen:
                    v2_seen.add(line)
                    v2_lines.append(line)
        if v2_lines:
            chunks.append("# SOURCE: Iranian\n" + "\n".join(v2_lines))

        epro_raw = fut_epro.result()
        if epro_raw:
            epro_dec = decode_subscription_body(epro_raw)
            if epro_dec:
                chunks.append(f"# SOURCE: EPro\n{epro_dec.strip()}")

    return "\n".join(chunks)


# ---------------------------------------------------------------------------
# Link Parsing
# ---------------------------------------------------------------------------
def parse_generic_uri(link: str, protocol: str, source: str, known_name: str, known_code: str) -> Optional[ServerEntry]:
    try:
        u = urlsplit(link)
    except Exception:
        return None
    if not u.hostname or not u.port or not (1 <= u.port <= 65535):
        return None
    remark = unquote(u.fragment or "").strip()
    qs = parse_qs(u.query, keep_blank_values=True)
    params: Dict[str, str] = {k: (v[0] if v else "") for k, v in qs.items()}
    if u.username:
        user = unquote(u.username)
        if protocol in ("vless", "tuic"):
            params["uuid"] = user
        if u.password:
            params["password"] = unquote(u.password)
        elif protocol in ("trojan", "hysteria2"):
            params["password"] = user
        elif protocol == "tuic":
            params["password"] = ""
    country, cc = infer_country(remark, known_name, known_code)
    return ServerEntry(
        protocol=protocol,
        host=u.hostname.strip("[]"),
        port=int(u.port),
        raw_link=link,
        source=source,
        remark=remark,
        country=country,
        country_code=cc,
        params=params,
    )


def parse_vmess_uri(link: str, source: str, known_name: str, known_code: str) -> Optional[ServerEntry]:
    payload = link[len("vmess://"):].strip()
    if "#" in payload:
        payload = payload.split("#", 1)[0]
    decoded = try_b64_decode(payload)
    if not decoded:
        return None
    try:
        obj = json.loads(decoded)
    except Exception:
        return None
    host = str(obj.get("add", "")).strip()
    try:
        port = int(str(obj.get("port", "")).strip())
    except Exception:
        return None
    uuid = str(obj.get("id", "")).strip()
    if not host or not uuid or not (1 <= port <= 65535):
        return None
    remark = str(obj.get("ps", "")).strip()
    params = {
        "uuid": uuid,
        "aid": str(obj.get("aid", "0")),
        "security": str(obj.get("scy", obj.get("security", "auto"))),
        "net": str(obj.get("net", "tcp")),
        "type": str(obj.get("type", "")),
        "host": str(obj.get("host", "")),
        "path": str(obj.get("path", "")),
        "tls": str(obj.get("tls", "")),
        "sni": str(obj.get("sni", "")),
        "fp": str(obj.get("fp", "")),
        "alpn": str(obj.get("alpn", "")),
    }
    country, cc = infer_country(remark, known_name, known_code)
    return ServerEntry(
        protocol="vmess", host=host, port=port, raw_link=link, source=source,
        remark=remark, country=country, country_code=cc, params=params,
    )


def parse_ss_uri(link: str, source: str, known_name: str, known_code: str) -> Optional[ServerEntry]:
    rest = link[len("ss://"):].strip()
    remark = ""
    if "#" in rest:
        rest, frag = rest.split("#", 1)
        remark = unquote(frag).strip()
    query_str = ""
    if "?" in rest:
        rest, query_str = rest.split("?", 1)
    if "@" in rest:
        userinfo, hostport = rest.rsplit("@", 1)
        if ":" not in userinfo:
            dec = try_b64_decode(userinfo)
            if not dec or ":" not in dec:
                return None
            method, password = dec.split(":", 1)
        else:
            method, password = userinfo.split(":", 1)
            password = unquote(password)
    else:
        dec = try_b64_decode(rest)
        if not dec or "@" not in dec:
            return None
        userinfo, hostport = dec.rsplit("@", 1)
        if ":" not in userinfo:
            return None
        method, password = userinfo.split(":", 1)
    try:
        u = urlsplit(f"ss://{hostport}")
        if not u.hostname or not u.port:
            return None
    except Exception:
        return None
    params = {"method": method, "password": password}
    if query_str:
        qs = parse_qs(query_str)
        if "plugin" in qs and qs["plugin"]:
            params["plugin"] = qs["plugin"][0]
    country, cc = infer_country(remark, known_name, known_code)
    return ServerEntry(
        protocol="shadowsocks", host=u.hostname.strip("[]"), port=int(u.port),
        raw_link=link, source=source, remark=remark, country=country,
        country_code=cc, params=params,
    )


def parse_socks5_uri(link: str, source: str, known_name: str, known_code: str) -> Optional[ServerEntry]:
    try:
        u = urlsplit(link)
    except Exception:
        return None
    if not u.hostname or not u.port or not (1 <= u.port <= 65535):
        return None
    remark = unquote(u.fragment or "").strip()
    params: Dict[str, str] = {}
    if u.username:
        params["username"] = unquote(u.username)
    if u.password:
        params["password"] = unquote(u.password)
    country, cc = infer_country(remark, known_name, known_code)
    return ServerEntry(
        protocol="socks5", host=u.hostname.strip("[]"), port=int(u.port),
        raw_link=link, source=source, remark=remark, country=country,
        country_code=cc, params=params,
    )


def parse_link(line: str, source: str, known_name: str, known_code: str) -> Optional[ServerEntry]:
    low = line.lower()
    if low.startswith("vless://"):
        return parse_generic_uri(line, "vless", source, known_name, known_code)
    if low.startswith("vmess://"):
        return parse_vmess_uri(line, source, known_name, known_code)
    if low.startswith("trojan://"):
        return parse_generic_uri(line, "trojan", source, known_name, known_code)
    if low.startswith("hysteria2://") or low.startswith("hy2://"):
        return parse_generic_uri(line, "hysteria2", source, known_name, known_code)
    if low.startswith("tuic://"):
        return parse_generic_uri(line, "tuic", source, known_name, known_code)
    if low.startswith("ss://"):
        return parse_ss_uri(line, source, known_name, known_code)
    if low.startswith("socks5://") or low.startswith("socks://"):
        return parse_socks5_uri(line, source, known_name, known_code)
    return None


# Fixed display labels for the built-in sources. A new source is labelled
# automatically ("VPNGS 6", "VPNGS 7", ...) or from "# SOURCE: Name | Label".
SOURCE_LABELS: Dict[str, str] = {
    "FlareFeed": "VPNGS 1",
    "Au1rxx": "VPNGS 2",
    "CNTCafe": "VPNGS 3",
    "Iranian": "VPNGS 4",
    "EPro": "VPNGS 5",
}
_AUTO_SOURCE_LABELS: Dict[str, str] = {}


def source_label_for(source: str, explicit: str = "") -> str:
    """Return the cloud display label for a source name."""
    explicit = (explicit or "").strip()
    if explicit:
        return explicit
    source = (source or "").strip() or "FlareFeed"
    if source in SOURCE_LABELS:
        return SOURCE_LABELS[source]
    if source.lower().startswith("vpngs"):
        return source
    if source not in _AUTO_SOURCE_LABELS:
        used = set(SOURCE_LABELS.values()) | set(_AUTO_SOURCE_LABELS.values())
        number = 6
        while f"VPNGS {number}" in used:
            number += 1
        _AUTO_SOURCE_LABELS[source] = f"VPNGS {number}"
    return _AUTO_SOURCE_LABELS[source]


def parse_all_entries(feed_text: str) -> List[ServerEntry]:
    entries: List[ServerEntry] = []
    source = "FlareFeed"
    source_label = ""
    country_name = ""
    country_code = ""
    for raw_line in feed_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("#"):
            low = line.lower()
            if low.startswith("# source:"):
                spec = line[len("# source:"):].strip()
                parts = [p.strip() for p in spec.split("|", 1)]
                source = parts[0] or "FlareFeed"
                source_label = parts[1] if len(parts) > 1 else ""
                country_name, country_code = "", ""
            elif "au1rxx" in low:
                source, source_label, country_name, country_code = "Au1rxx", "", "", ""
            elif "cntcafe" in low or "mahsanet" in low:
                source, source_label, country_name, country_code = "CNTCafe", "", "", ""
            elif "iranian" in low:
                source, source_label, country_name, country_code = "Iranian", "", "", ""
            elif "epro" in low:
                source, source_label, country_name, country_code = "EPro", "", "", ""
            elif "flarefeed" in low:
                source, source_label, country_name, country_code = "FlareFeed", "", "", ""
            elif low.startswith("# country:"):
                spec = line[10:].strip()
                if spec.upper() == "OTHER":
                    country_name, country_code = "", ""
                else:
                    parts = [p.strip() for p in spec.split("|")]
                    country_code = parts[0].lower() if parts else ""
                    country_name = parts[1] if len(parts) > 1 else ""
            continue

        token = line.replace(" ", "%20")
        if "://" not in token:
            continue
        entry = parse_link(token, source, country_name, country_code)
        if entry is None:
            continue
        entry.source_label = source_label
        if entry.is_cloudflare:
            continue
        if not is_valid_host_syntax(entry.host):
            continue
        entries.append(entry)
    return entries


# ---------------------------------------------------------------------------
# DNS resolution + IP:Port deduplication
# ---------------------------------------------------------------------------
async def resolve_all_addresses(entries: List[ServerEntry], dns_concurrency: int = 120) -> List[ServerEntry]:
    """Resolve every public IPv4 A record for each domain.
    IP:Port duplicates are intentionally NOT removed here anymore; the same
    endpoint can carry several configs/protocols (one broken, one working), so
    duplicate removal happens AFTER probes/ranking."""
    dns_cache: Dict[str, List[str]] = {}
    unique_domains: List[str] = []
    seen_domains: Set[str] = set()

    for e in entries:
        try:
            ipaddress.ip_address(e.host)
            e.resolved_ips = [e.host]
            e.resolved_ip = e.host
        except ValueError:
            h_low = e.host.lower()
            if h_low not in seen_domains:
                seen_domains.add(h_low)
                unique_domains.append(h_low)

    loop = asyncio.get_running_loop()
    sem = asyncio.Semaphore(dns_concurrency)

    async def _resolve_one(domain: str) -> None:
        async with sem:
            try:
                infos = await asyncio.wait_for(
                    loop.getaddrinfo(domain, None, family=socket.AF_INET, type=socket.SOCK_STREAM),
                    timeout=3.0,
                )
                ips: List[str] = []
                for info in infos or []:
                    ip = info[4][0]
                    if is_public_ip(ip) and ip not in ips:
                        ips.append(ip)
                dns_cache[domain] = ips
            except Exception:
                dns_cache[domain] = []

    if unique_domains:
        print(f"[DNS] Resolving all A records for {len(unique_domains)} unique domains...")
        await asyncio.gather(*(_resolve_one(d) for d in unique_domains))

    resolved: List[ServerEntry] = []
    dropped_invalid_dns = 0
    multi_a_entries = 0
    total_addresses = 0

    for e in entries:
        if not e.resolved_ip:
            ips = dns_cache.get(e.host.lower()) or []
            if not ips:
                dropped_invalid_dns += 1
                continue
            e.resolved_ips = list(ips)
            e.resolved_ip = ips[0]
        total_addresses += len(e.resolved_ips)
        if len(e.resolved_ips) > 1:
            multi_a_entries += 1
        resolved.append(e)

    print(
        f"[DNS] resolved={len(resolved)}/{len(entries)} entries "
        f"(addresses={total_addresses}, multi-A entries={multi_a_entries}, "
        f"dropped invalid_dns={dropped_invalid_dns}); IP:Port dedupe deferred until after probing."
    )
    return resolved


# ---------------------------------------------------------------------------
# Phase 1: Async TCP Pre-filter
# ---------------------------------------------------------------------------
async def tcp_prefilter(
    entries: List[ServerEntry],
    timeout_s: float = 1.8,
    concurrency: int = 350,
) -> Tuple[List[ServerEntry], List[ServerEntry]]:
    udp_native = [e for e in entries if e.protocol in UDP_TRANSPORT_PROTOCOLS]
    tcp_candidates = [e for e in entries if e.protocol not in UDP_TRANSPORT_PROTOCOLS]

    sem = asyncio.Semaphore(concurrency)
    alive: List[ServerEntry] = []
    loop = asyncio.get_running_loop()
    endpoint_cache: Dict[str, asyncio.Future] = {}

    async def _probe_endpoint(ip: str, port: int) -> Optional[float]:
        key = f"{ip}:{port}"
        fut = endpoint_cache.get(key)
        if fut is None:
            fut = loop.create_future()
            endpoint_cache[key] = fut
            async with sem:
                t0 = time.perf_counter()
                latency: Optional[float] = None
                try:
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(ip, port), timeout=timeout_s
                    )
                    latency = round((time.perf_counter() - t0) * 1000.0, 1)
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass
                except Exception:
                    latency = None
                if not fut.done():
                    fut.set_result(latency)
        try:
            return await fut
        except Exception:
            return None

    async def _probe(e: ServerEntry) -> None:
        ips = list(e.resolved_ips or ([e.resolved_ip] if e.resolved_ip else []))
        if not ips:
            return
        # Try every DNS A record for this entry; keep the fastest TCP-alive one
        # first and preserve the rest as ordered fallbacks for stage 1.
        results = await asyncio.gather(*(_probe_endpoint(ip, e.port) for ip in ips))
        alive_pairs = sorted(
            [(lat, ip) for ip, lat in zip(ips, results) if lat is not None],
            key=lambda item: item[0],
        )
        if not alive_pairs:
            return
        e.tcp_latency_ms = alive_pairs[0][0]
        e.resolved_ip = alive_pairs[0][1]
        # Only TCP-alive addresses need a stage-1 engine attempt; dead ones
        # cannot carry a TCP-based proxy protocol anyway.
        e.resolved_ips = [ip for _, ip in alive_pairs]
        alive.append(e)

    print(
        f"[TCP] Pre-filtering {len(tcp_candidates)} TCP entries across all DNS A records "
        f"(UDP-native bypassed: {len(udp_native)})..."
    )
    t_start = time.perf_counter()
    await asyncio.gather(*(_probe(e) for e in tcp_candidates))
    elapsed = time.perf_counter() - t_start
    alive.sort(key=lambda e: e.tcp_latency_ms if e.tcp_latency_ms is not None else 999999.0)
    print(
        f"[TCP] Done in {elapsed:.1f}s: {len(alive)}/{len(tcp_candidates)} TCP-alive "
        f"(unique endpoints probed: {len(endpoint_cache)}), {len(udp_native)} UDP-native"
    )
    return alive, udp_native


# ---------------------------------------------------------------------------
# Config builders for sing-box / Xray local SOCKS5 probe
# ---------------------------------------------------------------------------
def _probe_connect_host(e: ServerEntry) -> str:
    """Address the engine actually connects to. We pin it to the specific DNS
    A record being probed (while TLS SNI / Host headers keep the original
    domain) so every A record can be tried independently."""
    return (e.connect_ip or e.resolved_ip or e.host).strip()


def build_singbox_outbound(e: ServerEntry) -> Optional[Dict[str, Any]]:
    p = e.params
    addr = _probe_connect_host(e)
    default_host = e.host if addr != e.host else ""

    if e.protocol == "vless":
        if not p.get("uuid"):
            return None
        ob: Dict[str, Any] = {
            "type": "vless", "tag": "proxy",
            "server": addr, "server_port": e.port,
            "uuid": p["uuid"],
        }
        if p.get("flow"):
            ob["flow"] = p["flow"]
        sec = (p.get("security") or "").lower()
        if sec in ("tls", "reality"):
            tls: Dict[str, Any] = {
                "enabled": True,
                "server_name": p.get("sni") or p.get("host") or e.host,
                "insecure": p.get("allowInsecure") in ("1", "true") or p.get("insecure") in ("1", "true"),
            }
            if p.get("fp"):
                tls["utls"] = {"enabled": True, "fingerprint": p["fp"]}
            if p.get("alpn"):
                tls["alpn"] = [x.strip() for x in p["alpn"].split(",") if x.strip()]
            if sec == "reality" and p.get("pbk"):
                tls["reality"] = {"enabled": True, "public_key": p["pbk"]}
                if p.get("sid"):
                    tls["reality"]["short_id"] = p["sid"]
            ob["tls"] = tls
        tr = _build_singbox_transport(p, default_host)
        if tr:
            ob["transport"] = tr
        return ob

    if e.protocol == "vmess":
        if not p.get("uuid"):
            return None
        ob = {
            "type": "vmess", "tag": "proxy",
            "server": addr, "server_port": e.port,
            "uuid": p["uuid"],
            "security": p.get("security") or "auto",
            "alter_id": int(p["aid"]) if str(p.get("aid", "0")).isdigit() else 0,
        }
        if (p.get("tls") or "").lower() == "tls":
            tls = {
                "enabled": True,
                "server_name": p.get("sni") or p.get("host") or e.host,
                "insecure": True,
            }
            if p.get("fp"):
                tls["utls"] = {"enabled": True, "fingerprint": p["fp"]}
            ob["tls"] = tls
        tr = _build_singbox_transport(p, default_host)
        if tr:
            ob["transport"] = tr
        return ob

    if e.protocol == "trojan":
        if not p.get("password"):
            return None
        ob = {
            "type": "trojan", "tag": "proxy",
            "server": addr, "server_port": e.port,
            "password": p["password"],
            "tls": {
                "enabled": True,
                "server_name": p.get("sni") or p.get("host") or e.host,
                "insecure": p.get("allowInsecure") in ("1", "true") or p.get("insecure") in ("1", "true"),
            },
        }
        tr = _build_singbox_transport(p, default_host)
        if tr:
            ob["transport"] = tr
        return ob

    if e.protocol == "hysteria2":
        if not p.get("password"):
            return None
        return {
            "type": "hysteria2", "tag": "proxy",
            "server": addr, "server_port": e.port,
            "password": p["password"],
            "tls": {
                "enabled": True,
                "server_name": p.get("sni") or e.host,
                "insecure": p.get("insecure") in ("1", "true") or p.get("allowInsecure") in ("1", "true"),
            },
        }

    if e.protocol == "tuic":
        if not p.get("uuid"):
            return None
        return {
            "type": "tuic", "tag": "proxy",
            "server": addr, "server_port": e.port,
            "uuid": p["uuid"],
            "password": p.get("password", ""),
            "congestion_control": p.get("congestion_control") or "bbr",
            "tls": {
                "enabled": True,
                "server_name": p.get("sni") or e.host,
                "insecure": p.get("allowInsecure") in ("1", "true") or p.get("insecure") in ("1", "true"),
                "alpn": [x.strip() for x in (p.get("alpn") or "h3").split(",") if x.strip()],
            },
        }

    if e.protocol == "shadowsocks":
        if not p.get("method") or not p.get("password"):
            return None
        return {
            "type": "shadowsocks", "tag": "proxy",
            "server": addr, "server_port": e.port,
            "method": p["method"],
            "password": p["password"],
        }

    if e.protocol == "socks5":
        ob = {
            "type": "socks", "tag": "proxy",
            "server": addr, "server_port": e.port,
            "version": "5",
        }
        if p.get("username"):
            ob["username"] = p["username"]
            ob["password"] = p.get("password", "")
        return ob

    return None


def _build_singbox_transport(p: Dict[str, str], default_host: str = "") -> Optional[Dict[str, Any]]:
    t = (p.get("type") or p.get("net") or "tcp").lower()
    host = p.get("host") or default_host
    if t == "ws":
        tr: Dict[str, Any] = {"type": "ws", "path": p.get("path") or "/"}
        if host:
            tr["headers"] = {"Host": host}
        return tr
    if t == "grpc":
        return {"type": "grpc", "service_name": p.get("serviceName") or p.get("path") or ""}
    if t in ("httpupgrade", "h2", "http"):
        tr = {"type": "httpupgrade" if t == "httpupgrade" else "http", "path": p.get("path") or "/"}
        if host:
            tr["host"] = host if t == "httpupgrade" else [host]
        return tr
    return None


def build_singbox_config(e: ServerEntry, socks_port: int) -> Optional[Dict[str, Any]]:
    ob = build_singbox_outbound(e)
    if not ob:
        return None
    return {
        "log": {"level": "error"},
        "dns": {
            "servers": [{"tag": "dns-direct", "type": "udp", "server": "1.1.1.1"}],
            "strategy": "ipv4_only",
        },
        "inbounds": [
            {"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": socks_port}
        ],
        "outbounds": [ob, {"type": "direct", "tag": "direct"}],
        "route": {"final": "proxy", "default_domain_resolver": "dns-direct"},
    }


def build_xray_config(e: ServerEntry, socks_port: int) -> Optional[Dict[str, Any]]:
    p = e.params
    if e.protocol not in ("vless", "vmess", "trojan"):
        return None
    if e.protocol in ("vless", "vmess") and not p.get("uuid"):
        return None
    if e.protocol == "trojan" and not p.get("password"):
        return None

    addr = _probe_connect_host(e)
    default_host = (p.get("host") or (e.host if addr != e.host else ""))
    ob: Dict[str, Any] = {"tag": "proxy", "protocol": e.protocol}
    if e.protocol == "vless":
        ob["settings"] = {"vnext": [{"address": addr, "port": e.port, "users": [{"id": p["uuid"], "encryption": "none"}]}]}
    elif e.protocol == "vmess":
        ob["settings"] = {"vnext": [{"address": addr, "port": e.port, "users": [{"id": p["uuid"], "alterId": 0, "security": p.get("security") or "auto"}]}]}
    else:
        ob["settings"] = {"servers": [{"address": addr, "port": e.port, "password": p["password"]}]}

    sec = (p.get("security") or p.get("tls") or "none").lower()
    stream: Dict[str, Any] = {
        "network": (p.get("type") or p.get("net") or "tcp").lower(),
        "security": sec if sec in ("tls", "reality") else "none",
    }
    if stream["network"] == "xhttp":
        stream["xhttpSettings"] = {"path": p.get("path") or "/", "host": default_host, "mode": p.get("mode") or "auto"}
    if sec == "tls":
        # Xray >= 26.6 removed allowInsecure entirely (even true => config error).
        # Use standard certificate verification plus optional share-link pins.
        tls_settings: Dict[str, Any] = {
            "serverName": p.get("sni") or p.get("host") or e.host,
        }
        if p.get("alpn"):
            tls_settings["alpn"] = [x.strip() for x in p["alpn"].split(",") if x.strip()]
        if p.get("fp"):
            tls_settings["fingerprint"] = p["fp"]
        if p.get("pcs"):
            tls_settings["pinnedPeerCertSha256"] = p["pcs"]
        if p.get("vcn"):
            tls_settings["verifyPeerCertByName"] = p["vcn"]
        stream["tlsSettings"] = tls_settings
    elif sec == "reality" and p.get("pbk"):
        stream["realitySettings"] = {
            "serverName": p.get("sni") or e.host,
            "publicKey": p["pbk"],
            "shortId": p.get("sid", ""),
            "fingerprint": p.get("fp") or "chrome",
        }
    ob["streamSettings"] = stream

    return {
        "log": {"loglevel": "error", "access": "none"},
        "inbounds": [
            {"tag": "socks-in", "listen": "127.0.0.1", "port": socks_port, "protocol": "socks", "settings": {"auth": "noauth", "udp": True}}
        ],
        "outbounds": [ob, {"tag": "direct", "protocol": "freedom"}],
    }


# ---------------------------------------------------------------------------
# Phase 2: Real SOCKS5 UDP STUN + 10-packet burst probe
# ---------------------------------------------------------------------------
def get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def build_stun_socks5_datagram(stun_ip_bytes: bytes, stun_port: int, tx_id: bytes) -> bytes:
    stun_req = bytearray(20)
    stun_req[1] = 0x01  # Binding Request
    stun_req[4:8] = b"\x21\x12\xA4\x42"  # Magic cookie
    stun_req[8:20] = tx_id
    header = bytearray(10)
    header[3] = 0x01  # IPv4
    header[4:8] = stun_ip_bytes
    header[8] = (stun_port >> 8) & 0xFF
    header[9] = stun_port & 0xFF
    return bytes(header) + bytes(stun_req)


def is_valid_stun_response(packet: bytes, tx_id: bytes) -> bool:
    if len(packet) < 30:
        return False
    atyp = packet[3]
    if atyp == 0x01:
        offset = 10
    elif atyp == 0x04:
        offset = 22
    elif atyp == 0x03:
        offset = 7 + packet[4]
    else:
        return False
    stun = packet[offset:]
    if len(stun) < 20:
        return False
    msg_type = (stun[0] << 8) | stun[1]
    if msg_type != 0x0101:  # Binding Success Response
        return False
    if stun[4:8] != b"\x21\x12\xA4\x42":
        return False
    return stun[8:20] == tx_id


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("EOF from SOCKS5")
        buf.extend(chunk)
    return bytes(buf)


def socks5_udp_stun_probe(socks_port: int, stun_ip: str, stun_port: int = STUN_PORT) -> Optional[Dict[str, Any]]:
    stun_ip_bytes = socket.inet_aton(stun_ip)
    ctrl = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ctrl.settimeout(2.5)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    try:
        ctrl.connect(("127.0.0.1", socks_port))
        ctrl.sendall(b"\x05\x01\x00")
        greeting = recv_exact(ctrl, 2)
        if greeting != b"\x05\x00":
            return None
        ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        reply = recv_exact(ctrl, 4)
        if reply[0] != 0x05 or reply[1] != 0x00:
            return None
        atyp = reply[3]
        if atyp == 0x01:
            relay_ip = socket.inet_ntoa(recv_exact(ctrl, 4))
        elif atyp == 0x04:
            recv_exact(ctrl, 16)
            return None
        elif atyp == 0x03:
            dlen = recv_exact(ctrl, 1)[0]
            domain = recv_exact(ctrl, dlen).decode("ascii", errors="ignore")
            relay_ip = socket.gethostbyname(domain)
        else:
            return None
        port_b = recv_exact(ctrl, 2)
        relay_port = (port_b[0] << 8) | port_b[1]
        if relay_port == 0:
            return None
        if relay_ip == "0.0.0.0":
            relay_ip = "127.0.0.1"
        relay = (relay_ip, relay_port)

        # Warmup (-1) + STUN_SAMPLE_COUNT measured RTT samples
        timings: List[float] = []
        for sample in range(-1, STUN_SAMPLE_COUNT):
            tx_id = os.urandom(12)
            pkt = build_stun_socks5_datagram(stun_ip_bytes, stun_port, tx_id)
            udp.settimeout(0.85)
            t0 = time.perf_counter()
            try:
                udp.sendto(pkt, relay)
                while True:
                    remaining = 0.85 - (time.perf_counter() - t0)
                    if remaining <= 0:
                        raise socket.timeout()
                    udp.settimeout(remaining)
                    data, _ = udp.recvfrom(2048)
                    if is_valid_stun_response(data, tx_id):
                        if sample >= 0:
                            timings.append((time.perf_counter() - t0) * 1000.0)
                        break
            except (socket.timeout, OSError):
                pass
            if sample == 1 and not timings:
                return None
            if 0 <= sample < STUN_SAMPLE_COUNT - 1:
                time.sleep(0.08)

        if len(timings) < STUN_MIN_SAMPLES:
            return None

        # 20-packet UDP burst phase (strict max 5% loss => at most 1 lost packet)
        tx_ids = [os.urandom(12) for _ in range(UDP_BURST_COUNT)]
        sent_at: List[float] = []
        for tx_id in tx_ids:
            sent_at.append(time.perf_counter())
            try:
                udp.sendto(build_stun_socks5_datagram(stun_ip_bytes, stun_port, tx_id), relay)
            except OSError:
                pass

        window_s = max(1.0, min(2.4, (min(timings) * 4.0) / 1000.0))
        deadline = time.perf_counter() + window_s
        answered = [False] * UDP_BURST_COUNT
        burst_rtts: List[float] = []
        pending = UDP_BURST_COUNT
        while pending > 0:
            rem = deadline - time.perf_counter()
            if rem <= 0:
                break
            udp.settimeout(rem)
            try:
                data, _ = udp.recvfrom(2048)
            except (socket.timeout, OSError):
                break
            now = time.perf_counter()
            for i, tx_id in enumerate(tx_ids):
                if not answered[i] and is_valid_stun_response(data, tx_id):
                    answered[i] = True
                    pending -= 1
                    burst_rtts.append((now - sent_at[i]) * 1000.0)
                    break

        loss_pct = ((UDP_BURST_COUNT - len(burst_rtts)) * 100.0) / UDP_BURST_COUNT
        if loss_pct > UDP_BURST_MAX_LOSS_PERCENT:
            return None

        # Second verification round after a short pause to catch flaky tunnels
        # that stall or drop right after a burst.
        time.sleep(REVERIFY_PAUSE_S)
        reverify_ok = 0
        for r_idx in range(REVERIFY_PROBES):
            tx_id = os.urandom(12)
            pkt = build_stun_socks5_datagram(stun_ip_bytes, stun_port, tx_id)
            t0 = time.perf_counter()
            try:
                udp.sendto(pkt, relay)
                while True:
                    remaining = 0.85 - (time.perf_counter() - t0)
                    if remaining <= 0:
                        raise socket.timeout()
                    udp.settimeout(remaining)
                    data, _ = udp.recvfrom(2048)
                    if is_valid_stun_response(data, tx_id):
                        timings.append((time.perf_counter() - t0) * 1000.0)
                        reverify_ok += 1
                        break
            except (socket.timeout, OSError):
                pass
            if r_idx < REVERIFY_PROBES - 1:
                time.sleep(0.08)

        if reverify_ok < REVERIFY_MIN_OK:
            return None

        # Classic sequential jitter (mean |RTT[i] - RTT[i-1]|) + total spread.
        diffs = [abs(timings[i] - timings[i - 1]) for i in range(1, len(timings))]
        avg_jitter = (sum(diffs) / len(diffs)) if diffs else 0.0
        all_rtts = timings + burst_rtts
        max_jitter = max(all_rtts) - min(all_rtts)
        st = sorted(timings)
        mid = len(st) // 2
        median_ms = st[mid] if len(st) % 2 == 1 else (st[mid - 1] + st[mid]) / 2.0
        unstable = (
            avg_jitter > UNSTABLE_AVG_JITTER_MS
            or max_jitter > UNSTABLE_JITTER_MS
            or len(timings) < (STUN_SAMPLE_COUNT + REVERIFY_MIN_OK - 1)
            or loss_pct > 0.0
        )

        return {
            "passed": True,
            "latency_ms": round(median_ms, 1),
            "jitter_ms": round(avg_jitter, 1),
            "max_jitter_ms": round(max_jitter, 1),
            "loss_percent": round(loss_pct, 1),
            "samples": len(timings),
            "burst_sent": UDP_BURST_COUNT,
            "burst_received": len(burst_rtts),
            "reverify_ok": reverify_ok,
            "unstable": unstable,
        }
    except Exception:
        return None
    finally:
        try:
            udp.close()
        except Exception:
            pass
        try:
            ctrl.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Post-STUN checks through the same local SOCKS5 tunnel:
#   exit IP/GeoIP, HTTP TTFB, NAT type, short burst speed.
# ---------------------------------------------------------------------------
def _socks5_open(socks_port: int, host: str, port: int, timeout: float = 4.0) -> socket.socket:
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    try:
        s.settimeout(timeout)
        s.sendall(b"\x05\x01\x00")
        if recv_exact(s, 2) != b"\x05\x00":
            raise ConnectionError("SOCKS5 auth rejected")
        host_b = host.encode("ascii", errors="ignore")
        req = bytearray([0x05, 0x01, 0x00, 0x03, len(host_b)])
        req.extend(host_b)
        req.extend(bytes([(port >> 8) & 0xFF, port & 0xFF]))
        s.sendall(bytes(req))
        reply = recv_exact(s, 4)
        if reply[0] != 0x05 or reply[1] != 0x00:
            raise ConnectionError(f"SOCKS5 connect failed: {reply[1]}")
        atyp = reply[3]
        if atyp == 0x01:
            recv_exact(s, 4)
        elif atyp == 0x04:
            recv_exact(s, 16)
        elif atyp == 0x03:
            recv_exact(s, recv_exact(s, 1)[0])
        else:
            raise ConnectionError("SOCKS5 bad address type")
        recv_exact(s, 2)
        return s
    except Exception:
        try:
            s.close()
        except Exception:
            pass
        raise


def http_via_socks(
    socks_port: int,
    host: str,
    path: str,
    scheme: str = "http",
    port: Optional[int] = None,
    timeout: float = 5.0,
    max_bytes: int = 1024 * 1024,
) -> Optional[Dict[str, Any]]:
    """Minimal HTTP(S) GET through the local SOCKS5 proxy. Returns status,
    headers/body preview and first-byte (TTFB) latency in milliseconds."""
    dest_port = port or (443 if scheme == "https" else 80)
    started = time.perf_counter()
    try:
        s = _socks5_open(socks_port, host, dest_port, timeout=timeout)
        try:
            if scheme == "https":
                ctx = ssl.create_default_context()
                s = ctx.wrap_socket(s, server_hostname=host)
            s.settimeout(timeout)
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                "User-Agent: VPNGS-CloudScanner/1.0\r\n"
                "Accept: */*\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
            send_at = time.perf_counter()
            s.sendall(req)
            first_byte_at: Optional[float] = None
            buf = bytearray()
            while len(buf) < max_bytes:
                chunk = s.recv(min(65536, max_bytes - len(buf)))
                if not chunk:
                    break
                if first_byte_at is None:
                    first_byte_at = time.perf_counter()
                buf.extend(chunk)
                if b"\r\n\r\n" in buf and len(buf) > 4096 and max_bytes <= 65536:
                    break
            if not buf:
                return None
            header_end = buf.find(b"\r\n\r\n")
            head = bytes(buf[:header_end if header_end >= 0 else len(buf)]).decode("iso-8859-1", errors="ignore")
            lines = head.split("\r\n")
            status = 0
            parts = lines[0].split()
            if len(parts) >= 2 and parts[1].isdigit():
                status = int(parts[1])
            body = bytes(buf[header_end + 4:]) if header_end >= 0 else b""
            ttfb_ms = ((first_byte_at or time.perf_counter()) - send_at) * 1000.0
            total_s = max(1e-6, time.perf_counter() - send_at)
            return {
                "status": status,
                "headers": lines[1:],
                "body": body,
                "ttfb_ms": round(ttfb_ms, 1),
                "elapsed_s": total_s,
                "bytes": len(body),
            }
        finally:
            try:
                s.close()
            except Exception:
                pass
    except Exception:
        return None


def _parse_cloudflare_trace(body: bytes) -> Tuple[str, str]:
    text = body.decode("utf-8", errors="ignore")
    data: Dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            data[k.strip()] = v.strip()
    ip = data.get("ip", "")
    loc = data.get("loc", "").lower()
    if loc == "xx":
        loc = ""
    return ip, loc


def _parse_exit_provider(name: str, body: bytes) -> Tuple[str, str]:
    try:
        obj = json.loads(body.decode("utf-8", errors="ignore"))
    except Exception:
        return "", ""
    if not isinstance(obj, dict):
        return "", ""
    if name == "cloudflare_trace":
        return _parse_cloudflare_trace(body)
    if name == "ip-api":
        if str(obj.get("status") or "").lower() == "fail":
            return "", ""
        return str(obj.get("query") or ""), str(obj.get("countryCode") or "").lower()
    if name == "ipwho.is":
        if obj.get("success") is False:
            return "", ""
        ip = str(obj.get("ip") or "")
        cc = str(obj.get("country_code") or "").lower()
        if not cc and isinstance(obj.get("connection"), dict):
            cc = str(obj["connection"].get("country_code") or "").lower()
        return ip, cc
    if name == "ipinfo.io":
        return str(obj.get("ip") or ""), str(obj.get("country") or "").lower()
    return "", ""


def fetch_exit_info(socks_port: int) -> Tuple[str, str]:
    """Real exit IP and country code observed from outside through the tunnel.
    Tries multiple independent providers so a Cloudflare bot wall/outage or a
    single provider failure does not hide the exit location."""
    ip_only = ""
    for name, host, path, scheme, timeout in EXIT_INFO_PROVIDERS:
        res = http_via_socks(socks_port, host, path, scheme=scheme, timeout=timeout, max_bytes=8192)
        if not res or res.get("status") not in (200, 301, 302):
            continue
        ip, cc = _parse_exit_provider(name, res.get("body") or b"")
        if ip and cc:
            return ip, cc
        if ip and not ip_only:
            ip_only = ip
    return ip_only, ""


def is_fake_proxy_exit(exit_ip: str, resolved_ip: str) -> bool:
    """A transparent/fake proxy exits from the very server IP we connected to."""
    return bool(exit_ip and resolved_ip and exit_ip.strip() == resolved_ip.strip())


def parse_stun_mapped(packet: bytes) -> Optional[Tuple[str, int]]:
    """Extract XOR-MAPPED-ADDRESS from a SOCKS5-framed STUN response."""
    if len(packet) < 30:
        return None
    atyp = packet[3]
    if atyp == 0x01:
        offset = 10
    elif atyp == 0x04:
        offset = 22
    elif atyp == 0x03:
        offset = 7 + packet[4]
    else:
        return None
    stun = packet[offset:]
    if len(stun) < 20:
        return None
    magic = b"\x21\x12\xA4\x42"
    pos = 20
    while pos + 4 <= len(stun):
        attr_type = (stun[pos] << 8) | stun[pos + 1]
        attr_len = (stun[pos + 2] << 8) | stun[pos + 3]
        value = stun[pos + 4:pos + 4 + attr_len]
        if len(value) < attr_len:
            break
        if attr_type == 0x0020 and attr_len >= 8:  # XOR-MAPPED-ADDRESS
            fam = value[1]
            xport = ((value[2] << 8) | value[3]) ^ 0x2112
            if fam == 0x01 and attr_len >= 8:
                raw_ip = bytes(b ^ m for b, m in zip(value[4:8], magic))
                return socket.inet_ntoa(raw_ip), xport
            if fam == 0x02 and attr_len >= 20:
                return None, xport
        pos += 4 + attr_len
    return None


def detect_nat_type(socks_port: int, stun_targets: Sequence[Tuple[str, int]]) -> str:
    """Endpoint-independent mapping => full_cone; different mapped ports for
    two destinations => symmetric. Needs two reachable STUN servers.
    Restricted cone cannot be separated from full cone without an external
    sender, so it is reported as full_cone."""
    ctrl = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ctrl.settimeout(2.5)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    try:
        ctrl.connect(("127.0.0.1", socks_port))
        ctrl.sendall(b"\x05\x01\x00")
        if recv_exact(ctrl, 2) != b"\x05\x00":
            return "unknown"
        ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        reply = recv_exact(ctrl, 4)
        if reply[0] != 0x05 or reply[1] != 0x00:
            return "unknown"
        atyp = reply[3]
        if atyp == 0x01:
            relay_ip = socket.inet_ntoa(recv_exact(ctrl, 4))
        elif atyp == 0x03:
            dlen = recv_exact(ctrl, 1)[0]
            relay_ip = socket.gethostbyname(recv_exact(ctrl, dlen).decode("ascii", errors="ignore"))
        else:
            return "unknown"
        pb = recv_exact(ctrl, 2)
        relay_port = (pb[0] << 8) | pb[1]
        if relay_ip == "0.0.0.0":
            relay_ip = "127.0.0.1"
        relay = (relay_ip, relay_port)
        mapping: List[Tuple[str, int]] = []
        for target_ip, target_port in stun_targets:
            if not target_ip:
                continue
            tx_id = os.urandom(12)
            pkt = build_stun_socks5_datagram(socket.inet_aton(target_ip), target_port, tx_id)
            udp.settimeout(0.85)
            try:
                udp.sendto(pkt, relay)
                t0 = time.perf_counter()
                while time.perf_counter() - t0 < 0.85:
                    data, _ = udp.recvfrom(2048)
                    if is_valid_stun_response(data, tx_id):
                        mapped = parse_stun_mapped(data)
                        if mapped:
                            mapping.append(mapped)
                        break
            except (socket.timeout, OSError):
                continue
            time.sleep(0.05)
        if len(mapping) < 2:
            return "unknown"
        return "full_cone" if mapping[0] == mapping[1] else "symmetric"
    except Exception:
        return "unknown"
    finally:
        try:
            udp.close()
        except Exception:
            pass
        try:
            ctrl.close()
        except Exception:
            pass


def _socks5_udp_assoc(socks_port: int, timeout: float = 2.5) -> Tuple[socket.socket, socket.socket, Tuple[str, int]]:
    ctrl = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ctrl.settimeout(timeout)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    try:
        ctrl.connect(("127.0.0.1", socks_port))
        ctrl.sendall(b"\x05\x01\x00")
        if recv_exact(ctrl, 2) != b"\x05\x00":
            raise ConnectionError("SOCKS5 auth rejected")
        ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        reply = recv_exact(ctrl, 4)
        if reply[0] != 0x05 or reply[1] != 0x00:
            raise ConnectionError("SOCKS5 UDP associate failed")
        atyp = reply[3]
        if atyp == 0x01:
            relay_ip = socket.inet_ntoa(recv_exact(ctrl, 4))
        elif atyp == 0x03:
            dlen = recv_exact(ctrl, 1)[0]
            relay_ip = socket.gethostbyname(recv_exact(ctrl, dlen).decode("ascii", errors="ignore"))
        else:
            raise ConnectionError("SOCKS5 bad relay address")
        pb = recv_exact(ctrl, 2)
        relay_port = (pb[0] << 8) | pb[1]
        if relay_ip == "0.0.0.0":
            relay_ip = "127.0.0.1"
        if relay_port == 0:
            raise ConnectionError("SOCKS5 zero relay port")
        return ctrl, udp, (relay_ip, relay_port)
    except Exception:
        try:
            udp.close()
        except Exception:
            pass
        try:
            ctrl.close()
        except Exception:
            pass
        raise


def _dns_packet(host: str, tx_id: bytes) -> bytes:
    q = bytearray(tx_id)
    q += b"\x01\x00"  # standard query, recursion desired
    q += b"\x00\x01\x00\x00\x00\x00\x00\x00"
    for label in host.split("."):
        b = label.encode("ascii")
        q.append(len(b))
        q.extend(b)
    q += b"\x00\x00\x01\x00\x01"  # QTYPE A, QCLASS IN
    return bytes(q)


def check_dns_via_socks(socks_port: int, host: str = "www.google.com") -> Optional[float]:
    """Resolve a domain through the tunnel using UDP DNS and return ms."""
    try:
        ctrl, udp, relay = _socks5_udp_assoc(socks_port)
    except Exception:
        return None
    try:
        for dns_ip in ("1.1.1.1", "8.8.8.8", "9.9.9.9"):
            tx_id = os.urandom(2)
            query = _dns_packet(host, tx_id)
            header = bytearray(10)
            header[3] = 0x01
            header[4:8] = socket.inet_aton(dns_ip)
            header[8] = 0
            header[9] = 53
            pkt = bytes(header) + query
            t0 = time.perf_counter()
            try:
                udp.sendto(pkt, relay)
                while time.perf_counter() - t0 < 1.2:
                    udp.settimeout(max(0.05, 1.2 - (time.perf_counter() - t0)))
                    data, _ = udp.recvfrom(2048)
                    atyp = data[3] if len(data) > 3 else 0
                    off = 10 if atyp == 0x01 else (22 if atyp == 0x04 else (7 + data[4] if atyp == 0x03 and len(data) > 4 else len(data)))
                    stun = data[off:]
                    if len(stun) >= 12 and stun[:2] == tx_id and (stun[2] & 0x80) and (stun[3] & 0x0F) == 0:
                        return round((time.perf_counter() - t0) * 1000.0, 1)
            except (socket.timeout, OSError):
                continue
        return None
    finally:
        try:
            udp.close()
        except Exception:
            pass
        try:
            ctrl.close()
        except Exception:
            pass


def measure_tls_handshake(socks_port: int, host: str = "www.cloudflare.com", port: int = 443) -> Optional[float]:
    """Time a full TLS handshake through the tunnel (TCP + TLS)."""
    t0 = time.perf_counter()
    try:
        s = _socks5_open(socks_port, host, port, timeout=4.0)
        try:
            ctx = ssl.create_default_context()
            s = ctx.wrap_socket(s, server_hostname=host)
            return round((time.perf_counter() - t0) * 1000.0, 1)
        finally:
            try:
                s.close()
            except Exception:
                pass
    except Exception:
        return None


def measure_tls_handshake_any(socks_port: int, hosts: Sequence[str] = tuple(TLS_CHECK_HOSTS)) -> Tuple[Optional[float], str]:
    """Try several independent TLS endpoints so one blocked provider is not fatal."""
    for host in hosts:
        ms = measure_tls_handshake(socks_port, host=host)
        if ms is not None:
            return ms, host
    return None, ""


def _stun_rtts_during_socks(socks_port: int, stun_ip: str, count: int = 5, timeout: float = 0.7) -> List[float]:
    try:
        ctrl, udp, relay = _socks5_udp_assoc(socks_port)
    except Exception:
        return []
    rtts: List[float] = []
    try:
        ip_b = socket.inet_aton(stun_ip)
        for i in range(count):
            tx_id = os.urandom(12)
            pkt = build_stun_socks5_datagram(ip_b, STUN_PORT, tx_id)
            t0 = time.perf_counter()
            try:
                udp.sendto(pkt, relay)
                while time.perf_counter() - t0 < timeout:
                    udp.settimeout(max(0.05, timeout - (time.perf_counter() - t0)))
                    data, _ = udp.recvfrom(2048)
                    if is_valid_stun_response(data, tx_id):
                        rtts.append((time.perf_counter() - t0) * 1000.0)
                        break
            except (socket.timeout, OSError):
                pass
            if i < count - 1:
                time.sleep(0.08)
        return rtts
    finally:
        try:
            udp.close()
        except Exception:
            pass
        try:
            ctrl.close()
        except Exception:
            pass


def _download_speed_target(
    socks_port: int,
    target: Dict[str, Any],
    stun_ip: str,
    idle_latency_ms: Optional[float],
) -> Optional[Dict[str, Optional[float]]]:
    """Download ~512 KB from one target through the tunnel and sample STUN
    latency while loaded. Returns None on HTTP error/block/timeout."""
    result: Dict[str, Any] = {"speed_mbps": None, "bufferbloat_ms": None, "bloat_max_ms": None}
    host = str(target["host"])
    port = int(target.get("port") or 443)
    path = str(target["path"])
    use_tls = bool(target.get("tls", True))
    # Reader thread: only records bytes/elapsed, never touches the probe socket.
    state: Dict[str, Any] = {"bytes": 0, "elapsed": 0.0, "status": 0, "started": False, "done": False}

    def download() -> None:
        try:
            s = _socks5_open(socks_port, host, port, timeout=6.0)
            try:
                if use_tls:
                    ctx = ssl.create_default_context()
                    s = ctx.wrap_socket(s, server_hostname=host)
                s.settimeout(BURST_SPEED_TIMEOUT_S)
                req = (
                    f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
                    "User-Agent: VPNGS-CloudScanner/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
                ).encode("ascii")
                send_at = time.perf_counter()
                state["started"] = True
                s.sendall(req)
                first = True
                head = b""
                while True:
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    if first:
                        head += chunk
                        if b"\r\n\r\n" in head:
                            header_end = head.find(b"\r\n\r\n")
                            parts = head[:header_end].split(b"\r\n", 1)[0].split()
                            if len(parts) >= 2 and parts[1].isdigit():
                                state["status"] = int(parts[1])
                            state["bytes"] += max(0, len(head) - header_end - 4)
                            state["elapsed"] = max(1e-6, time.perf_counter() - send_at)
                            first = False
                        elif len(head) > 8192:
                            break
                        continue
                    state["bytes"] += len(chunk)
                    state["elapsed"] = max(1e-6, time.perf_counter() - send_at)
                    if state["bytes"] >= BURST_SPEED_BYTES:
                        break
            finally:
                try:
                    s.close()
                except Exception:
                    pass
        except Exception:
            pass
        finally:
            state["done"] = True

    t = threading.Thread(target=download, daemon=True)
    t.start()
    # Wait briefly for the download to start, then sample latency while loaded.
    deadline = time.perf_counter() + 1.0
    while not state["started"] and not state["done"] and time.perf_counter() < deadline:
        time.sleep(0.01)
    loaded_rtts: List[float] = []
    if state["started"]:
        loaded_rtts = _stun_rtts_during_socks(socks_port, stun_ip, count=5)
    t.join(timeout=BURST_SPEED_TIMEOUT_S + 2.0)
    if state["status"] != 200 or state["bytes"] < 16384 or state["elapsed"] <= 0:
        return None
    mbps = (state["bytes"] * 8.0) / (state["elapsed"] * 1_000_000.0)
    result["speed_mbps"] = round(mbps, 2)
    if loaded_rtts and idle_latency_ms is not None:
        loaded_sorted = sorted(loaded_rtts)
        loaded_med = loaded_sorted[len(loaded_sorted) // 2]
        bloat = max(0.0, loaded_med - idle_latency_ms)
        result["bufferbloat_ms"] = round(bloat, 1)
        result["bloat_max_ms"] = round(max(0.0, max(loaded_rtts) - idle_latency_ms), 1)
    return result


def measure_speed_and_bloat(
    socks_port: int, stun_ip: str, idle_latency_ms: Optional[float]
) -> Optional[Dict[str, Optional[float]]]:
    """Try independent speed targets. 403/429 or a Cloudflare block on one
    target simply moves to the next; None means no usable measurement (not a
    fatal server failure)."""
    for target in SPEED_TARGETS:
        info = _download_speed_target(socks_port, target, stun_ip, idle_latency_ms)
        if info and info.get("speed_mbps") is not None:
            info["speed_target"] = str(target["host"])
            return info
    return None


def check_http_connectivity(socks_port: int) -> Optional[Dict[str, Any]]:
    """Multi-target HTTP reachability check. Succeeds when any independent
    target returns a 2xx/3xx response. Cloudflare 403/429 bot challenges are
    NOT treated as a server failure: they prove HTTP works through the tunnel."""
    blocked: Optional[Dict[str, Any]] = None
    for host, path, scheme in HTTP_CONNECTIVITY_TARGETS:
        res = http_via_socks(socks_port, host, path, scheme=scheme, timeout=4.5, max_bytes=4096)
        if not res:
            continue
        status = int(res.get("status") or 0)
        if 200 <= status < 400:
            return {
                "status": status,
                "ttfb_ms": res.get("ttfb_ms"),
                "host": host,
                "blocked": False,
            }
        if status in (403, 429):
            candidate = {
                "status": status,
                "ttfb_ms": res.get("ttfb_ms"),
                "host": host,
                "blocked": True,
            }
            if blocked is None or status == 429:
                blocked = candidate
    return blocked


def check_services_via_socks(socks_port: int) -> Dict[str, Dict[str, Any]]:
    """Informational reachability for Roblox, Discord and YouTube through the
    tunnel. Never rejects a server: Cloudflare/bot walls can give false failures."""
    targets = [
        ("roblox", "www.roblox.com", "/", "https"),
        ("discord", "discord.com", "/", "https"),
        ("youtube", "www.youtube.com", "/generate_204", "https"),
    ]

    def probe(item: Tuple[str, str, str, str]) -> Tuple[str, Dict[str, Any]]:
        key, host, path, scheme = item
        res = http_via_socks(socks_port, host, path, scheme=scheme, timeout=4.0, max_bytes=8192)
        ok = bool(res and 200 <= res["status"] < 500)
        return key, {
            "ok": ok,
            "status": res["status"] if res else 0,
            "ms": res["ttfb_ms"] if res else None,
        }

    result: Dict[str, Dict[str, Any]] = {
        key: {"ok": False, "status": 0, "ms": None} for key, _, _, _ in targets
    }
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
            for key, value in ex.map(probe, targets):
                result[key] = value
    except Exception:
        pass
    return result


def run_post_udp_checks(
    socks_port: int,
    stun_targets: Sequence[Tuple[str, int]],
    stun_ip: str,
    idle_latency_ms: Optional[float],
    resolved_ip: str = "",
) -> Tuple[Optional[Dict[str, Any]], str]:
    """Stage-2 quality measurements through the local SOCKS5 tunnel.
    Returns (result, failure_reason); failure_reason is empty on success.
    Missing speed measurement (all targets blocked/unavailable) is NOT fatal;
    a measured speed below the minimum is."""
    # HTTP reachability: multi-target, 2xx/3xx wins; Cloudflare 403/429 is tolerated.
    http_res = check_http_connectivity(socks_port)
    if not http_res:
        return None, "http_failed"
    # DNS must resolve through the tunnel (dead DNS breaks browsing/game launchers).
    dns_ms = check_dns_via_socks(socks_port)
    if dns_ms is None:
        return None, "dns_failed"
    # Full TLS handshake against several independent endpoints.
    tls_ms, tls_host = measure_tls_handshake_any(socks_port)
    if tls_ms is None:
        return None, "tls_failed"
    exit_ip, exit_cc = fetch_exit_info(socks_port)
    same_exit_ip = is_fake_proxy_exit(exit_ip, resolved_ip)
    nat_type = detect_nat_type(socks_port, stun_targets)
    services = check_services_via_socks(socks_port)
    speed_info = measure_speed_and_bloat(socks_port, stun_ip, idle_latency_ms)
    speed_mbps: Optional[float] = None
    bloat_ms: Optional[float] = None
    bloat_max_ms: Optional[float] = None
    speed_target = ""
    if speed_info:
        speed_mbps = speed_info.get("speed_mbps")
        bloat_ms = speed_info.get("bufferbloat_ms")
        bloat_max_ms = speed_info.get("bloat_max_ms")
        speed_target = str(speed_info.get("speed_target") or "")
        if speed_mbps is not None and speed_mbps < MIN_BURST_SPEED_MBPS:
            return None, "speed_too_low"
    return {
        "http_status": http_res["status"],
        "http_ttfb_ms": http_res["ttfb_ms"],
        "http_blocked": bool(http_res.get("blocked")),
        "http_target": http_res.get("host", ""),
        "dns_ms": dns_ms,
        "tls_ms": tls_ms,
        "tls_host": tls_host,
        "bufferbloat_ms": bloat_ms,
        "bloat_max_ms": bloat_max_ms,
        "exit_ip": exit_ip,
        "exit_country_code": exit_cc,
        "same_exit_ip": same_exit_ip,
        "fake_proxy": same_exit_ip,
        "nat_type": nat_type,
        "speed_mbps": speed_mbps,
        "speed_target": speed_target,
        "services": services,
        "fake_proxy": False,
    }, ""


def wait_for_port(port: int, proc: subprocess.Popen, timeout_s: float = 2.8) -> bool:
    deadline = time.perf_counter() + timeout_s
    while time.perf_counter() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return True
        except OSError:
            time.sleep(0.08)
    return False


def _stop_engine(proc: Optional[subprocess.Popen], cfg_path: Optional[str]) -> None:
    if proc is not None and proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=1.5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
    if cfg_path:
        try:
            if os.path.exists(cfg_path):
                os.remove(cfg_path)
        except Exception:
            pass


def _start_engine(
    e: ServerEntry,
    singbox_bin: str,
    xray_bin: Optional[str],
    tmp_dir: str,
) -> Tuple[Optional[subprocess.Popen], Optional[str], int]:
    """Launch sing-box/Xray with a config for this server. Sets failure_stage
    and returns (None, None, port) if the engine could not start."""
    e.failure_stage = ""
    socks_port = get_free_port()
    use_xray = e.requires_xray and xray_bin is not None
    if e.requires_xray and not use_xray:
        e.failure_stage = "engine_unavailable"
        return None, None, socks_port
    cfg = build_xray_config(e, socks_port) if use_xray else build_singbox_config(e, socks_port)
    if not cfg:
        e.failure_stage = "config_invalid"
        return None, None, socks_port

    cfg_path = os.path.join(tmp_dir, f"cfg_{socks_port}_{random.randint(1000,9999)}.json")
    try:
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump(cfg, f)
    except Exception:
        e.failure_stage = "config_invalid"
        return None, None, socks_port

    cmd = [xray_bin, "run", "-c", cfg_path] if use_xray else [singbox_bin, "run", "-c", cfg_path]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        e.failure_stage = "engine_start_failed"
        _stop_engine(None, cfg_path)
        return None, None, socks_port
    if not wait_for_port(socks_port, proc, timeout_s=2.8):
        e.failure_stage = "engine_start_failed"
        _stop_engine(proc, cfg_path)
        return None, None, socks_port
    return proc, cfg_path, socks_port


def probe_udp_stage1(
    e: ServerEntry,
    singbox_bin: str,
    xray_bin: Optional[str],
    stun_ip: str,
    tmp_dir: str,
) -> Optional[Dict[str, Any]]:
    """Stage 1 (fast): tunnel works and real UDP (STUN + burst + re-verify) passes.
    A domain entry may have several DNS A records (e.resolved_ips); every
    address is tried in order until one establishes the UDP tunnel. The
    working address is pinned in resolved_ip/connect_ip for stage 2 and for
    fake-proxy comparison, while TLS SNI / Host headers keep the domain."""
    candidate_ips: List[str] = []
    for ip in (e.resolved_ips or ([e.resolved_ip] if e.resolved_ip else [e.host])):
        ip = (ip or "").strip()
        if ip and ip not in candidate_ips:
            candidate_ips.append(ip)
    if not candidate_ips:
        candidate_ips = [e.host]

    failures: List[str] = []
    for ip in candidate_ips:
        e.connect_ip = ip
        proc, cfg_path, socks_port = _start_engine(e, singbox_bin, xray_bin, tmp_dir)
        if proc is None:
            failure = e.failure_stage or "engine_start_failed"
            failures.append(failure)
            # Config/engine problems are independent of the chosen A record.
            if failure in ("config_invalid", "engine_unavailable"):
                break
            continue
        try:
            res = socks5_udp_stun_probe(socks_port, stun_ip, stun_port=STUN_PORT)
            if res:
                e.resolved_ip = ip
                e.failure_stage = "udp_passed"
                return res
            failures.append("stun_failed")
        except Exception:
            failures.append("probe_exception")
        finally:
            _stop_engine(proc, cfg_path)

    e.connect_ip = ""
    non_infra = [f for f in failures if f not in INFRA_FAILURE_STAGES]
    if non_infra:
        e.failure_stage = non_infra[-1]
    elif failures:
        e.failure_stage = failures[-1]
    else:
        e.failure_stage = "stun_failed"
    return None


def probe_quality_stage2(
    e: ServerEntry,
    singbox_bin: str,
    xray_bin: Optional[str],
    stun_ip: str,
    tmp_dir: str,
    stun_targets: Optional[Sequence[Tuple[str, int]]] = None,
) -> Optional[Dict[str, Any]]:
    """Stage 2: quality measurements for stage-1 survivors only."""
    proc, cfg_path, socks_port = _start_engine(e, singbox_bin, xray_bin, tmp_dir)
    if proc is None:
        return None
    try:
        extras, reason = run_post_udp_checks(
            socks_port,
            stun_targets or [(stun_ip, STUN_PORT)],
            stun_ip,
            e.udp_latency_ms,
            resolved_ip=e.resolved_ip,
        )
        if extras is None:
            e.failure_stage = reason or "post_checks_failed"
            return None
        e.exit_ip = str(extras.get("exit_ip") or "")
        e.exit_country_code = str(extras.get("exit_country_code") or "").lower()
        e.exit_country = COUNTRY_NAMES.get(e.exit_country_code, e.exit_country_code.upper())
        e.same_exit_ip = bool(extras.get("same_exit_ip") or extras.get("fake_proxy"))
        e.failure_stage = "passed"
        return extras
    except Exception:
        e.failure_stage = "quality_exception"
        return None
    finally:
        _stop_engine(proc, cfg_path)


def assign_clean_names(servers: List[ServerEntry]) -> None:
    counters: Dict[str, int] = {}
    for s in servers:
        label = s.country or (s.country_code.upper() if s.country_code else "Global")
        idx = counters.get(label, 0) + 1
        counters[label] = idx
        if not s.remark or s.host in s.remark:
            s.remark = f"{label} • #{idx:02d}"


# ---------------------------------------------------------------------------
# Cloud Firestore Upload (OAuth2, atomic generation publish, <900 KB chunks)
# ---------------------------------------------------------------------------
DEFAULT_FIREBASE_PROJECT_ID = "invertible-pipe-452821-h7"
MAX_FIRESTORE_PAYLOAD_BYTES = 850 * 1024  # Safe margin under 900 KB / 1 MiB limit


def _to_firestore_value(value: Any) -> Dict[str, Any]:
    if value is None:
        return {"nullValue": None}
    if isinstance(value, bool):
        return {"booleanValue": value}
    if isinstance(value, int):
        return {"integerValue": str(value)}
    if isinstance(value, float):
        return {"doubleValue": value}
    return {"stringValue": str(value)}


def _to_firestore_fields(data: Dict[str, Any]) -> Dict[str, Any]:
    return {"fields": {k: _to_firestore_value(v) for k, v in data.items()}}


def _chunk_servers(servers: List[Dict[str, Any]], max_bytes: int = MAX_FIRESTORE_PAYLOAD_BYTES) -> List[str]:
    """Splits a list of server dicts into compact JSON array strings each <= max_bytes (UTF-8)."""
    chunks: List[str] = []
    current: List[str] = []
    current_bytes = 2  # "[]"
    for srv in servers:
        encoded = json.dumps(srv, ensure_ascii=False, separators=(",", ":"))
        item_bytes = len(encoded.encode("utf-8"))
        sep = 1 if current else 0
        if current and (current_bytes + sep + item_bytes) > max_bytes:
            chunks.append("[" + ",".join(current) + "]")
            current = [encoded]
            current_bytes = 2 + item_bytes
        else:
            current.append(encoded)
            current_bytes += sep + item_bytes
    if current:
        chunks.append("[" + ",".join(current) + "]")
    return chunks


def _get_firestore_auth_headers() -> Tuple[Dict[str, str], str]:
    sa_json = os.environ.get("FIREBASE_SERVICE_ACCOUNT", "").strip()
    if not sa_json:
        raise RuntimeError(
            "Missing FIREBASE_SERVICE_ACCOUNT secret required to write to Cloud Firestore."
        )
    from google.auth.transport.requests import Request as GoogleAuthRequest
    from google.oauth2 import service_account

    info = json.loads(sa_json)
    project_id = str(info.get("project_id") or "").strip()
    creds = service_account.Credentials.from_service_account_info(
        info,
        scopes=[
            "https://www.googleapis.com/auth/datastore",
        ],
    )
    creds.refresh(GoogleAuthRequest())
    headers = {
        "Authorization": f"Bearer {creds.token}",
        "Content-Type": "application/json; charset=utf-8",
    }
    return headers, project_id


def _firestore_patch_doc(
    base_url: str, collection: str, doc_id: str, fields_data: Dict[str, Any], headers: Dict[str, str]
) -> None:
    url = f"{base_url}/{collection}/{doc_id}"
    body = json.dumps(_to_firestore_fields(fields_data), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    resp = requests.patch(url, data=body, headers=headers, timeout=45)
    if not (200 <= resp.status_code < 300):
        raise RuntimeError(f"Firestore PATCH {collection}/{doc_id} failed: HTTP {resp.status_code} -> {resp.text[:350]}")


def _firestore_read_fields(
    base_url: str,
    collection: str,
    doc_id: str,
    headers: Dict[str, str],
    mask: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    try:
        url = f"{base_url}/{collection}/{doc_id}"
        if mask:
            url += "?" + "&".join(f"mask.fieldPaths={field}" for field in mask)
        resp = requests.get(url, headers=headers, timeout=20)
        if resp.status_code != 200:
            return {}
        return resp.json().get("fields") or {}
    except Exception:
        return {}


def _fields_string(fields: Dict[str, Any], key: str) -> str:
    return str((fields.get(key) or {}).get("stringValue") or "")


def _fields_int(fields: Dict[str, Any], key: str) -> int:
    raw = (fields.get(key) or {}).get("integerValue")
    try:
        return int(raw) if raw is not None else 0
    except (TypeError, ValueError):
        return 0


def _firestore_delete_doc(base_url: str, collection: str, doc_id: str, headers: Dict[str, str]) -> None:
    try:
        requests.delete(f"{base_url}/{collection}/{doc_id}", headers=headers, timeout=15)
    except Exception:
        pass


def _generation_chunk_doc_id(doc_id: str, generation_id: str, idx: int) -> str:
    return f"{doc_id}_g_{generation_id}_chunk_{idx}"


def _new_generation_id() -> str:
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + os.urandom(4).hex()


def _read_manifest_servers(
    base_url: str,
    collection: str,
    doc_id: str,
    fields: Dict[str, Any],
    headers: Dict[str, str],
) -> List[Dict[str, Any]]:
    payload_json = _fields_string(fields, "payload_json")
    if payload_json:
        try:
            data = json.loads(payload_json)
            return data if isinstance(data, list) else []
        except Exception:
            return []
    chunk_count = _fields_int(fields, "chunk_count")
    if chunk_count <= 0:
        return []
    generation_id = _fields_string(fields, "generation_id")
    servers: List[Dict[str, Any]] = []
    for idx in range(chunk_count):
        chunk_doc_id = (
            _generation_chunk_doc_id(doc_id, generation_id, idx)
            if generation_id
            else f"{doc_id}_chunk_{idx}"
        )
        ch_fields = _firestore_read_fields(base_url, collection, chunk_doc_id, headers)
        chunk_json = _fields_string(ch_fields, "payload_json")
        if not chunk_json:
            continue
        try:
            data = json.loads(chunk_json)
            if isinstance(data, list):
                servers.extend(data)
        except Exception:
            continue
    return servers


def _history_doc_id(doc_id: str) -> str:
    return f"{doc_id}{HISTORY_DOC_SUFFIX}"


def _encode_history_entry(entry: Dict[str, Any]) -> str:
    return "|".join([
        str(entry.get("window") or ""),
        str(entry.get("last_success") or ""),
        str(int(entry.get("last_seen_epoch") or 0)),
        str(entry.get("first_seen") or ""),
    ])


def _decode_history_entry(raw: Any) -> Optional[Dict[str, Any]]:
    if isinstance(raw, dict):
        raw = _encode_history_entry(raw)
    if not isinstance(raw, str) or not raw:
        return None
    parts = raw.split("|", 3)
    if len(parts) < 3:
        return None
    window = "".join(ch for ch in parts[0] if ch in "01")[-HISTORY_WINDOW:]
    try:
        last_seen_epoch = int(parts[2])
    except (TypeError, ValueError):
        last_seen_epoch = 0
    return {
        "window": window,
        "last_success": parts[1],
        "last_seen_epoch": last_seen_epoch,
        "first_seen": parts[3] if len(parts) > 3 else "",
    }


def _update_history_window(previous_window: str, passed: bool) -> str:
    bits = "".join(ch for ch in (previous_window or "") if ch in "01")
    bits += "1" if passed else "0"
    return bits[-HISTORY_WINDOW:]


def _window_stats(window: str) -> Dict[str, Any]:
    bits = "".join(ch for ch in (window or "") if ch in "01")[-HISTORY_WINDOW:]
    length = len(bits)
    passes = bits.count("1")
    streak = 0
    for ch in reversed(bits):
        if ch == "1":
            streak += 1
        else:
            break
    uptime = round((passes * 100.0) / length, 1) if length else 0.0
    history_score = round(min(1.0, passes / float(HISTORY_WINDOW)), 3)
    return {
        "streak": streak,
        "runs_seen": length,
        "uptime_percent": uptime,
        "history_score": history_score,
        "passes": passes,
    }


def _seed_history_entry_from_server(srv: Dict[str, Any], now_epoch: int) -> Dict[str, Any]:
    """First-run migration: derive an initial window from the old published
    record (streak/runs_seen) so existing stable servers are not reset."""
    try:
        streak = max(0, int(srv.get("streak") or 0))
    except (TypeError, ValueError):
        streak = 0
    try:
        runs_seen = max(0, int(srv.get("runs_seen") or 0))
    except (TypeError, ValueError):
        runs_seen = 0
    ones = max(1, min(HISTORY_WINDOW, streak or runs_seen or 1))
    last_success = str(srv.get("last_success") or srv.get("last_seen") or "")
    first_seen = str(srv.get("first_seen") or last_success)
    return {
        "window": "1" * ones,
        "last_success": last_success,
        "last_seen_epoch": now_epoch,
        "first_seen": first_seen,
    }


def load_history_store(
    project_id: str,
    collection: str = "vpngs",
    doc_id: str = "udp_servers",
) -> Dict[str, Dict[str, Any]]:
    """Load the lightweight history document (canonical_id -> last <=12 results)."""
    try:
        headers, sa_project_id = _get_firestore_auth_headers()
        effective_project = (project_id or sa_project_id or DEFAULT_FIREBASE_PROJECT_ID).strip()
        base_url = f"https://firestore.googleapis.com/v1/projects/{effective_project}/databases/(default)/documents"
        fields = _firestore_read_fields(base_url, collection, _history_doc_id(doc_id), headers)
        raw = _fields_string(fields, "history_json")
        if not raw:
            return {}
        data = json.loads(raw)
        if not isinstance(data, dict):
            return {}
        store: Dict[str, Dict[str, Any]] = {}
        for sid, raw_entry in data.items():
            entry = _decode_history_entry(raw_entry)
            if entry is not None:
                store[str(sid)] = entry
        print(f"[History] Loaded persistent history for {len(store)} servers.")
        return store
    except Exception as exc:
        print(f"[History][WARN] Could not read persistent history: {exc.__class__.__name__}")
        return {}


def save_history_store(
    project_id: str,
    collection: str,
    doc_id: str,
    store: Dict[str, Dict[str, Any]],
    updated_at: str,
) -> bool:
    """Persist the lightweight history document after a successful publish.
    Keeps the newest HISTORY_MAX_ENTRIES entries and caps serialized size."""
    try:
        headers, sa_project_id = _get_firestore_auth_headers()
        effective_project = (project_id or sa_project_id or DEFAULT_FIREBASE_PROJECT_ID).strip()
        base_url = f"https://firestore.googleapis.com/v1/projects/{effective_project}/databases/(default)/documents"
        ordered = sorted(
            store.items(),
            key=lambda kv: int(kv[1].get("last_seen_epoch") or 0),
            reverse=True,
        )[:HISTORY_MAX_ENTRIES]
        entries: List[Tuple[str, str]] = [
            (str(sid), _encode_history_entry(entry)) for sid, entry in ordered
        ]
        while True:
            raw = json.dumps(dict(entries), ensure_ascii=False, separators=(",", ":"))
            if len(raw.encode("utf-8")) <= HISTORY_MAX_DOC_BYTES or len(entries) <= 50:
                break
            entries = entries[: max(50, int(len(entries) * 0.8))]
        _firestore_patch_doc(
            base_url,
            collection,
            _history_doc_id(doc_id),
            {
                "schema_version": 2,
                "updated_at": updated_at,
                "history_json": raw,
            },
            headers,
        )
        print(
            f"[History] Saved persistent history for {len(entries)} servers "
            f"({len(raw.encode('utf-8')) / 1024.0:.1f} KB)."
        )
        return True
    except Exception as exc:
        print(f"[History][WARN] Could not save persistent history: {exc.__class__.__name__}: {exc}")
        return False


def load_previous_history(
    project_id: str,
    collection: str = "vpngs",
    doc_id: str = "udp_servers",
) -> Tuple[Dict[str, Dict[str, Any]], int, int, Dict[str, Dict[str, Any]]]:
    """Read the previous run's server list from Firestore and return
    (id -> history dict, previous total runs, previous published count,
     published servers by id/legacy alias).
    Old lists without history/count fields count as 1/0."""
    try:
        headers, sa_project_id = _get_firestore_auth_headers()
        effective_project = (project_id or sa_project_id or DEFAULT_FIREBASE_PROJECT_ID).strip()
        base_url = f"https://firestore.googleapis.com/v1/projects/{effective_project}/databases/(default)/documents"
        fields = _firestore_read_fields(base_url, collection, doc_id, headers)
        if not fields:
            return {}, 0, 0, {}
        prev_total_runs = _fields_int(fields, "total_runs")
        prev_updated_at = _fields_string(fields, "updated_at")
        servers = _read_manifest_servers(base_url, collection, doc_id, fields, headers)
        history: Dict[str, Dict[str, Any]] = {}
        servers_by_id: Dict[str, Dict[str, Any]] = {}
        max_runs_seen = 1
        for srv in servers:
            if not isinstance(srv, dict):
                continue
            sid = str(srv.get("id") or "")
            if not sid:
                continue
            try:
                streak = max(0, int(srv.get("streak"))) if srv.get("streak") is not None else 1
            except (TypeError, ValueError):
                streak = 1
            try:
                runs_seen = max(streak, int(srv.get("runs_seen"))) if srv.get("runs_seen") is not None else max(1, streak)
            except (TypeError, ValueError):
                runs_seen = max(1, streak)
            max_runs_seen = max(max_runs_seen, runs_seen)
            first_seen = str(srv.get("first_seen") or prev_updated_at or "")
            last_seen = str(srv.get("last_seen") or prev_updated_at or "")
            entry = {
                "streak": streak,
                "runs_seen": runs_seen,
                "first_seen": first_seen,
                "last_seen": last_seen,
            }
            keys = {sid}
            raw_link = str(srv.get("link") or "")
            if raw_link:
                keys.add(hashlib.sha256(raw_link.encode("utf-8", errors="ignore")).hexdigest()[:16])
            for key in keys:
                history[key] = entry
                servers_by_id[key] = srv
        if prev_total_runs <= 0:
            # Legacy manifest without total_runs: infer a safe lower bound.
            prev_total_runs = max_runs_seen
        previous_count = max(len(servers), _fields_int(fields, "total_udp_passed"))
        print(
            f"[History] Loaded previous published list for {len(servers)} servers "
            f"(aliases={len(history)}, runs={prev_total_runs})."
        )
        return history, prev_total_runs, previous_count, servers_by_id
    except Exception as exc:
        print(f"[History][WARN] Could not read previous history: {exc.__class__.__name__}")
        return {}, 0, 0, {}


def _parse_generations_json(raw: str) -> List[Dict[str, Any]]:
    try:
        data = json.loads(raw) if raw else []
    except Exception:
        return []
    result: List[Dict[str, Any]] = []
    if not isinstance(data, list):
        return result
    for item in data:
        if not isinstance(item, dict):
            continue
        gen_id = str(item.get("id") or "").strip()
        if not gen_id:
            continue
        try:
            chunk_count = max(0, int(item.get("chunk_count") or 0))
        except (TypeError, ValueError):
            chunk_count = 0
        result.append({"id": gen_id, "chunk_count": chunk_count})
    return result


def upload_to_firestore(
    payload: Dict[str, Any],
    project_id: str,
    collection: str = "vpngs",
    doc_id: str = "udp_servers",
) -> None:
    headers, sa_project_id = _get_firestore_auth_headers()
    effective_project = (project_id or sa_project_id or DEFAULT_FIREBASE_PROJECT_ID).strip()
    base_url = f"https://firestore.googleapis.com/v1/projects/{effective_project}/databases/(default)/documents"

    prev_fields = _firestore_read_fields(base_url, collection, doc_id, headers)
    prev_generation_id = _fields_string(prev_fields, "generation_id")
    prev_chunk_count = _fields_int(prev_fields, "chunk_count")
    prev_legacy_chunks = prev_chunk_count if (prev_chunk_count > 0 and not prev_generation_id) else 0

    # Existing generations are tracked in the manifest because Firestore REST
    # cannot list sub-documents without a query index. Keep only the newest two.
    prior_generations = _parse_generations_json(_fields_string(prev_fields, "generations_json"))
    if prev_generation_id and prev_chunk_count > 0 and not any(
        g["id"] == prev_generation_id for g in prior_generations
    ):
        prior_generations.insert(0, {"id": prev_generation_id, "chunk_count": prev_chunk_count})

    servers: List[Dict[str, Any]] = payload["servers"]
    single_json = json.dumps(servers, ensure_ascii=False, separators=(",", ":"))
    single_bytes = len(single_json.encode("utf-8"))
    payload_sha256 = hashlib.sha256(single_json.encode("utf-8")).hexdigest()
    generation_id = _new_generation_id()

    manifest: Dict[str, Any] = {
        "schema_version": int(payload.get("schema_version", 2)),
        "contract_version": str(payload.get("contract_version", CONTRACT_VERSION)),
        "total_runs": int(payload.get("total_runs", 1)),
        "updated_at": payload["updated_at"],
        "updated_at_epoch_ms": int(payload["updated_at_epoch_ms"]),
        "scanner": payload.get("scanner", "github-actions"),
        "total_raw": int(payload.get("total_raw", 0)),
        "total_deduped": int(payload.get("total_deduped", 0)),
        "total_tcp_alive": int(payload.get("total_tcp_alive", 0)),
        "total_scanned": int(payload.get("total_scanned", 0)),
        "total_udp_passed": int(payload.get("total_udp_passed", len(servers))),
        "sources_json": json.dumps(payload.get("sources", {}), ensure_ascii=False, separators=(",", ":")),
        "generation_id": generation_id,
        "payload_sha256": payload_sha256,
    }

    if single_bytes <= MAX_FIRESTORE_PAYLOAD_BYTES:
        new_chunks = 0
        generations = [{"id": generation_id, "chunk_count": 0}] + [
            g for g in prior_generations if g["id"] != generation_id
        ]
        manifest["chunk_count"] = 0
        manifest["payload_json"] = single_json
        manifest["generations_json"] = json.dumps(
            generations[:KEEP_GENERATIONS], ensure_ascii=False, separators=(",", ":")
        )
        print(
            f"[Firestore] Uploading {len(servers)} servers in 1 document "
            f"({collection}/{doc_id}, generation={generation_id}, {single_bytes / 1024.0:.1f} KB)..."
        )
        # A single document is inherently atomic; one PATCH publishes it.
        _firestore_patch_doc(base_url, collection, doc_id, manifest, headers)
        discarded_generations = generations[KEEP_GENERATIONS:]
    else:
        chunks = _chunk_servers(servers, MAX_FIRESTORE_PAYLOAD_BYTES)
        new_chunks = len(chunks)
        print(
            f"[Firestore] Payload is {single_bytes / 1024.0:.1f} KB (> {MAX_FIRESTORE_PAYLOAD_BYTES // 1024} KB); "
            f"uploading generation {generation_id} as {new_chunks} chunk docs..."
        )
        # Upload immutable generation-scoped chunks BEFORE swapping the manifest.
        uploaded_doc_ids: List[str] = []
        try:
            for idx, chunk_json in enumerate(chunks):
                chunk_doc_id = _generation_chunk_doc_id(doc_id, generation_id, idx)
                _firestore_patch_doc(
                    base_url,
                    collection,
                    chunk_doc_id,
                    {
                        "generation_id": generation_id,
                        "chunk_index": idx,
                        "chunk_count": new_chunks,
                        "updated_at": payload["updated_at"],
                        "payload_json": chunk_json,
                    },
                    headers,
                )
                uploaded_doc_ids.append(chunk_doc_id)
                print(
                    f"[Firestore] Uploaded {collection}/{chunk_doc_id} "
                    f"({len(chunk_json.encode('utf-8')) / 1024.0:.1f} KB)."
                )

            generations = [{"id": generation_id, "chunk_count": new_chunks}] + [
                g for g in prior_generations if g["id"] != generation_id
            ]
            manifest["chunk_count"] = new_chunks
            manifest["payload_json"] = ""
            manifest["generations_json"] = json.dumps(
                generations[:KEEP_GENERATIONS], ensure_ascii=False, separators=(",", ":")
            )
            # Publish atomically with one manifest PATCH. Clients only see the
            # complete old generation or the complete new generation.
            _firestore_patch_doc(base_url, collection, doc_id, manifest, headers)
            discarded_generations = generations[KEEP_GENERATIONS:]
        except Exception:
            # The manifest still points to the previous generation; remove our
            # orphaned new chunks so a failed run leaves no garbage behind.
            for chunk_doc_id in uploaded_doc_ids:
                _firestore_delete_doc(base_url, collection, chunk_doc_id, headers)
            raise

    # Best-effort cleanup AFTER the manifest has switched successfully.
    cleaned = 0
    for old in discarded_generations:
        for idx in range(int(old.get("chunk_count") or 0)):
            _firestore_delete_doc(
                base_url,
                collection,
                _generation_chunk_doc_id(doc_id, str(old["id"]), idx),
                headers,
            )
            cleaned += 1
    # Legacy chunk documents (pre-generation layout) are no longer referenced
    # once the new manifest with generation_id is live.
    for idx in range(prev_legacy_chunks):
        _firestore_delete_doc(base_url, collection, f"{doc_id}_chunk_{idx}", headers)
        cleaned += 1
    if cleaned:
        print(f"[Firestore] Cleaned up {cleaned} old chunk document(s).")

    print(
        f"[Firestore] Upload succeeded to {effective_project}/{collection}/{doc_id} "
        f"(generation={generation_id}, chunks={new_chunks}, sha256={payload_sha256[:12]}...)."
    )


DEFAULT_CONTRACT_VECTORS = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "contract",
    "canonical_id_vectors.json",
)

# Canonical ID test vectors embedded in the script so --self-test never depends
# on the optional contract/canonical_id_vectors.json file being present in the
# repository. Keep this list in sync with that file when vectors change.
BUILTIN_CONTRACT_VECTORS = [
    {
        "name": "vless-basic",
        "link": "vless://11111111-1111-1111-1111-111111111111@alpha.vpngs.net:443?security=reality&sni=www.vpngs.net&type=tcp&flow=xtls-rprx-vision#US-Node-1",
        "canonical_id": "824e9ba7d4ffb4bd70440bd3",
        "config_hash": "824e9ba7d4ffb4bd70440bd3d71b26e939b97851ec575949fc3b066b608c63e5",
    },
    {
        "name": "vless-uppercase-key",
        "link": "vless://22222222-2222-2222-2222-222222222222@beta.vpngs.net:8443?SNI=www.vpngs.net&security=tls&type=ws&path=%2Fws#DE-Node-2",
        "canonical_id": "6529fdae7a86313a46f071c5",
        "config_hash": "6529fdae7a86313a46f071c5e1c981ea144bf66b34f2cafc949af8b81166c78a",
    },
    {
        "name": "trojan-basic",
        "link": "trojan://s3cr3t@alpha.vpngs.net:443?sni=www.vpngs.net&type=ws&path=%2Fws#NL-Node",
        "canonical_id": "65e330f14100796ab8b0576c",
        "config_hash": "65e330f14100796ab8b0576ce4d0861f878f080b9d2eab44a582a9c8ed3fdef7",
    },
    {
        "name": "hysteria2-basic",
        "link": "hysteria2://hy2pass@hy.vpngs.net:443?sni=hy.vpngs.net&insecure=1#HY2-Node",
        "canonical_id": "436e2aedf857e0d8d3a378c8",
        "config_hash": "436e2aedf857e0d8d3a378c80b9ec671aef1df2ab7570c848bc8c0e190a8c8c7",
    },
    {
        "name": "hysteria2-userpass",
        "link": "hysteria2://user:pass@hy.vpngs.net:8443?sni=hy.vpngs.net#HY2-UserPass",
        "canonical_id": "ea55ea8486905bdf4fca6381",
        "config_hash": "ea55ea8486905bdf4fca6381f3f4c7b01be432e5069afcd15b41d5e786401cbe",
    },
    {
        "name": "tuic-basic",
        "link": "tuic://33333333-3333-3333-3333-333333333333:tuicpass@tuic.vpngs.net:443?congestion_control=bbr&alpn=h3#TUIC-Node",
        "canonical_id": "28728759a868b44191362c45",
        "config_hash": "28728759a868b44191362c45a8e935661a18141d2e60d9b64ab93d272f3d4ffa",
    },
    {
        "name": "tuic-no-pass",
        "link": "tuic://44444444-4444-4444-4444-444444444444@tuic.vpngs.net:8443?congestion_control=bbr#TUIC-NoPass",
        "canonical_id": "04252ce8fade7abaa6a1d613",
        "config_hash": "04252ce8fade7abaa6a1d6139c3a1c221b38fc8fe4548118823a3732593ec5f9",
    },
    {
        "name": "vmess-scy",
        "link": "vmess://eyJ2IjoiMiIsInBzIjoiVk1lc3MgTm9kZSIsImFkZCI6InZtLnZwbmdzLm5ldCIsInBvcnQiOiI0NDMiLCJpZCI6IjU1NTU1NTU1LTU1NTUtNTU1NS01NTU1LTU1NTU1NTU1NTU1NSIsImFpZCI6IjAiLCJzY3kiOiJhdXRvIiwibmV0Ijoid3MiLCJ0eXBlIjoibm9uZSIsImhvc3QiOiJjZG4udnBuZ3MubmV0IiwicGF0aCI6Ii92bSIsInRscyI6InRscyIsInNuaSI6ImNkbi52cG5ncy5uZXQiLCJmcCI6ImNocm9tZSIsImFscG4iOiJoMixodHRwLzEuMSJ9",
        "canonical_id": "08f341ef6aac557e15aca77c",
        "config_hash": "08f341ef6aac557e15aca77cb7cfa650f00cf2eeab86e9cf0b310e9eeb6ce983",
    },
    {
        "name": "vmess-security-field",
        "link": "vmess://eyJ2IjoiMiIsInBzIjoiVk1lc3MgQWx0IiwiYWRkIjoidm0yLnZwbmdzLm5ldCIsInBvcnQiOiI4NDQzIiwiaWQiOiI2NjY2NjY2Ni02NjY2LTY2NjYtNjY2Ni02NjY2NjY2NjY2NjYiLCJhaWQiOiIxIiwic2VjdXJpdHkiOiJhZXMtMTI4LWdjbSIsIm5ldCI6InRjcCIsInR5cGUiOiJodHRwIiwiaG9zdCI6ImNkbi52cG5ncy5uZXQiLCJwYXRoIjoiL2FsdCIsInRscyI6InRscyIsInNuaSI6ImNkbi52cG5ncy5uZXQiLCJmcCI6ImZpcmVmb3giLCJhbHBuIjoiaDIifQ==",
        "canonical_id": "d34f6a54ec418666861d6fa7",
        "config_hash": "d34f6a54ec418666861d6fa7cbfb1f49d3ed3e558c8dc88f8ba343891c40c6b5",
    },
    {
        "name": "shadowsocks-basic",
        "link": "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@ss.vpngs.net:8388#SS-Node",
        "canonical_id": "67977985bf752a9ae2638412",
        "config_hash": "67977985bf752a9ae263841235b1de75d9009aaceda3f52e2a460858ab2af96a",
    },
    {
        "name": "socks5-basic",
        "link": "socks5://sockuser:sockpass@socks.vpngs.net:1080#SOCKS-Node",
        "canonical_id": "166f4d123d5a31c57b874213",
        "config_hash": "166f4d123d5a31c57b8742135acee88ae6b3b5358b8f1183e2b23cc6a60904c4",
    },
]


def run_contract_self_test(vectors_path: Optional[str] = None) -> int:
    """Python half of the cross-language canonical ID contract test.

    Uses the external vectors file only when it was passed explicitly and
exists; otherwise falls back to the embedded BUILTIN_CONTRACT_VECTORS.
    """
    vectors = None
    if vectors_path and os.path.isfile(vectors_path):
        with open(vectors_path, "r", encoding="utf-8") as f:
            vectors = json.load(f)
        print(f"[SelfTest] Using external vectors: {vectors_path}")
    else:
        if vectors_path:
            print(f"[SelfTest] Vectors file not found ({vectors_path}); using built-in vectors.")
        vectors = BUILTIN_CONTRACT_VECTORS
    failures = 0
    # Diagnostic helpers must never change scan decisions.
    if abs(MIN_BURST_SPEED_MBPS - 0.5) > 1e-9:
        print(f"FAIL MIN_BURST_SPEED_MBPS expected 0.5, got {MIN_BURST_SPEED_MBPS}")
        failures += 1
    diag_entries = [
        ServerEntry("vless", "a.example", 443, "", country_code="FR", failure_stage="passed"),
        ServerEntry("vless", "b.example", 443, "", country_code="FR", failure_stage="stun_failed"),
        ServerEntry("vless", "c.example", 443, "", country_code="IT", failure_stage="speed_too_low"),
    ]
    diag_country = format_country_distribution(diag_entries, "candidates")
    diag_failures = format_failure_stages(diag_entries, "FR", "FR")
    if "FR=2" not in diag_country or "IT=1" not in diag_country or "total=3" not in diag_country:
        print(f"FAIL country distribution helper: {diag_country}")
        failures += 1
    if "not_passed=1/2" not in diag_failures or "stun_failed=1" not in diag_failures or "speed_too_low=0" not in diag_failures:
        print(f"FAIL failure stages helper: {diag_failures}")
        failures += 1
    for vector in vectors:
        name = str(vector.get("name") or vector.get("link") or "vector")
        link = str(vector["link"])
        entry = parse_link(link, "FlareFeed", "", "")
        if entry is None:
            print(f"FAIL {name}: parser returned None")
            failures += 1
            continue
        expected_id = str(vector["canonical_id"])
        expected_hash = str(vector["config_hash"])
        if entry.stable_id != expected_id:
            print(f"FAIL {name}: canonical_id {entry.stable_id} != {expected_id}")
            failures += 1
        elif entry.config_hash != expected_hash:
            print(f"FAIL {name}: config_hash {entry.config_hash} != {expected_hash}")
            failures += 1
        elif entry.protocol and entry.remark and entry.stable_id != parse_link(
            link.split("#", 1)[0] + "#renamed-fragment", "FlareFeed", "", ""
        ).stable_id:
            print(f"FAIL {name}: fragment rename changed canonical_id")
            failures += 1
        else:
            print(f"PASS {name}: {entry.stable_id}")

    # A tiny gate sanity test keeps the safety policy executable locally.
    gate_cases = [
        ((100, 30, 100, 0, False), True),
        ((100, 29, 100, 0, False), False),
        ((100, 5, 100, 0, False), False),
        ((100, 5, 100, 0, True), True),
        ((100, 100, 100, 20, False), False),
        ((100, 100, 9, 9, False), True),
    ]
    for (prev, cur, attempted, engine_fail, force), expected in gate_cases:
        allowed, reasons = evaluate_health_gate(prev, cur, attempted, engine_fail, force)
        if allowed != expected:
            print(f"FAIL health gate {(prev, cur, attempted, engine_fail, force)} -> {allowed} {reasons}")
            failures += 1
    # Per-country cap must stop one country from dominating candidates.
    cap_entries: List[ServerEntry] = []
    for i in range(200):
        cap_entries.append(ServerEntry("vless", f"us{i}.example", 443, "", source="FlareFeed", country_code="US"))
    for i in range(50):
        cap_entries.append(ServerEntry("vless", f"fr{i}.example", 443, "", source="FlareFeed", country_code="FR"))
    selected_cap = select_balanced_candidates(cap_entries, 200, MAX_CANDIDATES_PER_COUNTRY)
    us_selected = sum(1 for e in selected_cap if (e.country_code or "").upper() == "US")
    if us_selected > MAX_CANDIDATES_PER_COUNTRY or len(selected_cap) != 200:
        print(f"FAIL per-country cap: selected={len(selected_cap)} US={us_selected} (cap {MAX_CANDIDATES_PER_COUNTRY})")
        failures += 1
    else:
        print(f"PASS per-country cap: selected={len(selected_cap)} US={us_selected} (cap {MAX_CANDIDATES_PER_COUNTRY})")

    # exit_ip == resolved_ip must stay informational and never be a hard reject.
    if not is_fake_proxy_exit("1.2.3.4", "1.2.3.4"):
        print("FAIL same-exit-ip helper returned False for identical IPs")
        failures += 1
    else:
        print("PASS same-exit-ip helper keeps identical exit/resolved IP as informational tag")

    if failures == 0:
        print(f"Contract self-test passed: {len(vectors)} vectors + {len(gate_cases)} gate cases + cap/exist-ip checks.")
    return 1 if failures else 0


# ---------------------------------------------------------------------------
# Engine config preflight (validates every protocol config we build)
# ---------------------------------------------------------------------------
def _preflight_samples() -> List[ServerEntry]:
    uuid = "11111111-2222-4333-8444-555555555555"
    reality_pbk = base64.urlsafe_b64encode(bytes(range(32))).decode("ascii").rstrip("=")
    return [
        ServerEntry("vless", "example.com", 443, "", params={
            "uuid": uuid, "security": "tls", "sni": "example.com",
            "type": "ws", "path": "/", "host": "example.com",
        }),
        ServerEntry("vless", "example.com", 443, "", params={
            "uuid": uuid, "security": "reality", "sni": "www.example.com",
            "pbk": reality_pbk, "sid": "abcd", "fp": "chrome", "type": "tcp",
        }),
        ServerEntry("vmess", "example.com", 443, "", params={
            "uuid": uuid, "security": "auto", "aid": "0", "net": "tcp",
            "tls": "tls", "sni": "example.com",
        }),
        ServerEntry("trojan", "example.com", 443, "", params={
            "password": "test-password", "security": "tls",
            "sni": "example.com", "net": "tcp",
        }),
        ServerEntry("shadowsocks", "example.com", 8388, "", params={
            "method": "aes-256-gcm", "password": "test-password",
        }),
        ServerEntry("hysteria2", "example.com", 443, "", params={
            "password": "test-password", "sni": "example.com",
        }),
        ServerEntry("socks5", "example.com", 1080, "", params={}),
        ServerEntry("vless", "example.com", 443, "", params={
            "uuid": uuid, "security": "tls", "sni": "example.com",
            "type": "xhttp", "path": "/xhttp", "host": "example.com", "mode": "auto",
        }),
    ]


def run_engine_preflight(singbox_bin: str, xray_bin: Optional[str]) -> int:
    """Build representative configs with the exact production builders and run
    `sing-box check` / `xray run -test` before the real scan starts."""
    failures = 0
    checks = 0
    samples = _preflight_samples()
    with tempfile.TemporaryDirectory(prefix="vpngs_preflight_") as tmp_dir:
        for idx, entry in enumerate(samples):
            if entry.requires_xray:
                continue
            cfg = build_singbox_config(entry, 1080)
            if not cfg:
                print(f"FAIL preflight sing-box {entry.protocol}: builder returned None")
                failures += 1
                continue
            checks += 1
            cfg_path = os.path.join(tmp_dir, f"sb_{idx}_{entry.protocol}.json")
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(cfg, f)
            try:
                proc = subprocess.run(
                    [singbox_bin, "check", "-c", cfg_path],
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, timeout=25,
                )
                if proc.returncode != 0:
                    print(f"FAIL preflight sing-box {entry.protocol}: {(proc.stdout or '').strip()[:400]}")
                    failures += 1
                else:
                    print(f"PASS preflight sing-box {entry.protocol}")
            except Exception as exc:
                print(f"FAIL preflight sing-box {entry.protocol}: {exc}")
                failures += 1

        for idx, entry in enumerate(samples):
            if not entry.requires_xray:
                continue
            cfg = build_xray_config(entry, 1080)
            if not cfg:
                print(f"FAIL preflight xray {entry.protocol}: builder returned None")
                failures += 1
                continue
            checks += 1
            cfg_path = os.path.join(tmp_dir, f"xr_{idx}_{entry.protocol}.json")
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(cfg, f)
            if not xray_bin:
                print(f"FAIL preflight xray {entry.protocol}: xray binary not found")
                failures += 1
                continue
            try:
                proc = subprocess.run(
                    [xray_bin, "run", "-test", "-c", cfg_path],
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, timeout=25,
                )
                if proc.returncode != 0:
                    print(f"FAIL preflight xray {entry.protocol}: {(proc.stdout or '').strip()[-400:]}")
                    failures += 1
                else:
                    print(f"PASS preflight xray {entry.protocol}")
            except Exception as exc:
                print(f"FAIL preflight xray {entry.protocol}: {exc}")
                failures += 1

    if failures == 0:
        print(f"Engine preflight passed: {checks} configs validated (sing-box check + xray run -test).")
    else:
        print(f"Engine preflight failed: {failures} of {checks} configs invalid.", file=sys.stderr)
    return 1 if failures else 0


# ---------------------------------------------------------------------------
# Candidate selection with per-country cap
# ---------------------------------------------------------------------------
def select_balanced_candidates(
    entries: Sequence[ServerEntry],
    max_total: int,
    max_per_country: int = MAX_CANDIDATES_PER_COUNTRY,
) -> List[ServerEntry]:
    """Select up to max_total entries while capping how many come from any
    single country. First pass keeps source diversity (round-robin by source)
    and enforces the per-country cap; the second pass (fallback fill) tops up
    the remaining slots, prioritising countries that have not reached the cap.
    """
    candidates: List[ServerEntry] = []
    seen_ids: Set[str] = set()
    by_source: Dict[str, List[ServerEntry]] = {}
    for e in entries:
        by_source.setdefault(e.source, []).append(e)

    def _cc(e: ServerEntry) -> str:
        return (e.country_code or "").strip().upper() or "??"

    country_counts: Dict[str, int] = {}
    round_idx = 0
    while len(candidates) < max_total:
        added = False
        for src in list(by_source.keys()):
            bucket = by_source.get(src)
            if bucket and round_idx < len(bucket):
                item = bucket[round_idx]
                cc = _cc(item)
                if item.stable_id not in seen_ids and country_counts.get(cc, 0) < max_per_country:
                    seen_ids.add(item.stable_id)
                    candidates.append(item)
                    country_counts[cc] = country_counts.get(cc, 0) + 1
                    added = True
                    if len(candidates) >= max_total:
                        break
        if not added:
            break
        round_idx += 1

    if len(candidates) < max_total:
        remaining = [e for e in entries if e.stable_id not in seen_ids]
        remaining.sort(key=lambda e: country_counts.get(_cc(e), 0))
        for item in remaining:
            if len(candidates) >= max_total:
                break
            cc = _cc(item)
            if item.stable_id in seen_ids:
                continue
            if country_counts.get(cc, 0) >= max_per_country:
                continue
            seen_ids.add(item.stable_id)
            candidates.append(item)
            country_counts[cc] = country_counts.get(cc, 0) + 1

    return candidates


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> int:
    parser = argparse.ArgumentParser(description="VPNGS Centralized UDP Scanner")
    parser.add_argument("--singbox", default=shutil.which("sing-box") or "sing-box")
    parser.add_argument("--xray", default=shutil.which("xray") or "")
    parser.add_argument("--output", default="servers-udp.json")
    parser.add_argument("--max-udp-candidates", type=int, default=600,
                        help="Max candidate entries for stage-1 probing (IP:Port duplicates are kept until after probing)")
    parser.add_argument("--max-passed", type=int, default=0,
                        help="Final list cap applied AFTER ranking (0 = no cap / no early stop)")
    parser.add_argument("--udp-workers", type=int, default=16,
                        help="Stage-1 UDP probe workers")
    parser.add_argument("--quality-workers", type=int, default=6,
                        help="Stage-2 quality measurement workers (6-8 recommended)")
    parser.add_argument("--tcp-timeout", type=float, default=1.8)
    parser.add_argument("--tcp-concurrency", type=int, default=350)
    parser.add_argument("--upload-firestore", action="store_true")
    parser.add_argument("--force-publish", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--preflight", action="store_true",
                        help="Validate representative engine configs, then exit")
    parser.add_argument("--contract-vectors", default=None,
                        help="Optional external canonical ID vectors JSON; built-in vectors are used when omitted")
    parser.add_argument("--firebase-project", default=os.environ.get("FIREBASE_PROJECT_ID", DEFAULT_FIREBASE_PROJECT_ID))
    parser.add_argument("--firestore-collection", default="vpngs")
    parser.add_argument("--firestore-doc", default="udp_servers")
    args = parser.parse_args()

    if args.self_test:
        return run_contract_self_test(args.contract_vectors)

    if not shutil.which(args.singbox) and not os.path.isfile(args.singbox):
        print(f"[ERROR] sing-box binary not found: {args.singbox}", file=sys.stderr)
        return 2
    xray_bin = args.xray if (args.xray and (shutil.which(args.xray) or os.path.isfile(args.xray))) else None
    print(f"[Init] sing-box={args.singbox}, xray={xray_bin or 'not-found'}")
    if args.preflight:
        return run_engine_preflight(args.singbox, xray_bin)

    stun_ip = socket.gethostbyname(STUN_HOST)
    print(f"[Init] STUN server {STUN_HOST} -> {stun_ip}:{STUN_PORT}")
    stun_targets: List[Tuple[str, int]] = [(stun_ip, STUN_PORT)]
    try:
        alt_stun_ip = socket.gethostbyname(STUN_ALT_HOST)
        if alt_stun_ip:
            stun_targets.append((alt_stun_ip, STUN_ALT_PORT))
            print(f"[Init] NAT STUN server {STUN_ALT_HOST} -> {alt_stun_ip}:{STUN_ALT_PORT}")
    except OSError:
        print("[Init][WARN] Alternate STUN server unavailable; NAT type will be unknown.")

    feed_text = fetch_all_sources()
    if not feed_text.strip():
        print("[ERROR] No subscription feeds returned data.", file=sys.stderr)
        return 3

    raw_entries = parse_all_entries(feed_text)
    print(f"[Parse] Parsed {len(raw_entries)} valid-syntax entries (Cloudflare excluded).")
    if not raw_entries:
        print("[ERROR] Zero entries parsed from feeds.", file=sys.stderr)
        return 4

    # Resolve every A record per domain; keep same-IP:Port links so a broken
    # link cannot hide a working one (IP:Port dedupe happens AFTER probing).
    resolved_entries = asyncio.run(resolve_all_addresses(raw_entries))
    if not resolved_entries:
        print("[ERROR] Zero entries survived DNS validation.", file=sys.stderr)
        return 5

    tcp_alive, udp_native = asyncio.run(
        tcp_prefilter(resolved_entries, timeout_s=args.tcp_timeout, concurrency=args.tcp_concurrency)
    )

    # Interleave UDP-native + fastest TCP-alive with source diversity,
    # while capping how many candidates any single country may contribute.
    candidates: List[ServerEntry] = select_balanced_candidates(
        udp_native + tcp_alive,
        args.max_udp_candidates,
        MAX_CANDIDATES_PER_COUNTRY,
    )

    print(format_country_distribution(candidates, "candidates"))

    print(
        f"[UDP] Probing {len(candidates)} candidates (stage1 workers={args.udp_workers}, "
        f"stage2 quality workers={args.quality_workers}, max_passed="
        f"{args.max_passed if args.max_passed > 0 else 'unlimited'} after ranking)..."
    )
    stage1_passed: List[ServerEntry] = []
    passed: List[ServerEntry] = []
    engine_failures = 0
    probe_attempts = 0
    t_udp = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix="vpngs_udp_") as tmp_dir:
        # ---- Stage 1 (fast): tunnel + real UDP (STUN + burst + re-verify) ----
        t_stage1 = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.udp_workers)) as ex:
            future_map = {
                ex.submit(probe_udp_stage1, srv, args.singbox, xray_bin, stun_ip, tmp_dir): srv
                for srv in candidates
            }
            done = 0
            for fut in concurrent.futures.as_completed(future_map):
                done += 1
                probe_attempts += 1
                srv = future_map[fut]
                try:
                    res = fut.result()
                except Exception:
                    if not srv.failure_stage:
                        srv.failure_stage = "future_exception"
                    res = None
                if res:
                    srv.udp_passed = True
                    srv.udp_latency_ms = res["latency_ms"]
                    srv.udp_jitter_ms = res["jitter_ms"]
                    srv.udp_max_jitter_ms = res.get("max_jitter_ms", res["jitter_ms"])
                    srv.udp_loss_percent = res["loss_percent"]
                    srv.udp_samples = res["samples"]
                    srv.burst_sent = res["burst_sent"]
                    srv.burst_received = res["burst_received"]
                    srv.reverify_ok = res.get("reverify_ok", 0)
                    srv.unstable = res["unstable"]
                    stage1_passed.append(srv)
                else:
                    if srv.failure_stage in ("engine_start_failed", "engine_unavailable"):
                        engine_failures += 1
                    elif not srv.failure_stage:
                        srv.failure_stage = "unknown_failure"
                if done % 50 == 0 or done == len(candidates):
                    print(f"[UDP][Stage1] {done}/{len(candidates)} checked, {len(stage1_passed)} UDP-alive, {engine_failures} engine failures")
        print(
            f"[UDP][Stage1] Finished in {time.perf_counter() - t_stage1:.1f}s: "
            f"{len(stage1_passed)}/{len(candidates)} UDP-alive."
        )
        print(format_country_distribution(stage1_passed, "stage1_passed"))

        # ---- Stage 2: quality measurements for stage-1 survivors only ----
        t_stage2 = time.perf_counter()
        if stage1_passed:
            print(
                f"[UDP] Stage 2: measuring quality for {len(stage1_passed)} survivors "
                f"with {args.quality_workers} workers..."
            )
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.quality_workers)) as ex:
            future_map = {
                ex.submit(
                    probe_quality_stage2, srv, args.singbox, xray_bin, stun_ip, tmp_dir, stun_targets
                ): srv
                for srv in stage1_passed
            }
            done = 0
            for fut in concurrent.futures.as_completed(future_map):
                done += 1
                probe_attempts += 1
                srv = future_map[fut]
                try:
                    extras = fut.result()
                except Exception:
                    if not srv.failure_stage:
                        srv.failure_stage = "quality_exception"
                    extras = None
                if extras:
                    srv.exit_ip = str(extras.get("exit_ip") or "")
                    srv.exit_country_code = (extras.get("exit_country_code") or "").lower()
                    srv.same_exit_ip = bool(extras.get("same_exit_ip") or extras.get("fake_proxy"))
                    srv.exit_country = COUNTRY_NAMES.get(srv.exit_country_code, srv.exit_country_code.upper())
                    # Prefer the real exit country over the name/remark guess.
                    if srv.exit_country_code:
                        srv.country_code = srv.exit_country_code
                        srv.country = srv.exit_country
                    srv.http_status = extras.get("http_status")
                    srv.http_ttfb_ms = extras.get("http_ttfb_ms")
                    srv.dns_ms = extras.get("dns_ms")
                    srv.tls_ms = extras.get("tls_ms")
                    srv.bufferbloat_ms = extras.get("bufferbloat_ms")
                    srv.nat_type = extras.get("nat_type") or "unknown"
                    srv.speed_mbps = extras.get("speed_mbps")
                    srv.services = extras.get("services") or {}
                    srv.failure_stage = "passed"
                    passed.append(srv)
                else:
                    if srv.failure_stage in ("engine_start_failed", "engine_unavailable"):
                        engine_failures += 1
                    elif not srv.failure_stage:
                        srv.failure_stage = "post_checks_failed"
                if done % 25 == 0 or done == len(stage1_passed):
                    print(
                        f"[UDP][Stage2] {done}/{len(stage1_passed)} measured, "
                        f"{len(passed)} passed quality, {engine_failures} engine failures"
                    )
        print(
            f"[UDP][Stage2] Finished in {time.perf_counter() - t_stage2:.1f}s: "
            f"passed={len(passed)}/{len(stage1_passed)}."
        )

    print(
        f"[UDP] Finished in {time.perf_counter() - t_udp:.1f}s: {len(passed)} passed quality, "
        f"{engine_failures}/{probe_attempts} engine failures."
    )
    # Diagnostic: why candidates dropped out (one line, plus FR on its own line).
    print(format_failure_stages(candidates, "all"))
    print(format_failure_stages(candidates, "FR", "FR"))

    # ---- Persistent 12-check history per canonical_id ----
    prev_total_runs = 0
    previous_published_count = 0
    prev_servers_by_id: Dict[str, Dict[str, Any]] = {}
    history_store: Dict[str, Dict[str, Any]] = {}
    if args.upload_firestore:
        _prev_history, prev_total_runs, previous_published_count, prev_servers_by_id = load_previous_history(
            args.firebase_project, args.firestore_collection, args.firestore_doc
        )
        history_store = load_history_store(
            args.firebase_project, args.firestore_collection, args.firestore_doc
        )
    total_runs = prev_total_runs + 1
    now_utc = datetime.now(timezone.utc)
    now_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    now_epoch = int(now_utc.timestamp())
    prev_snapshot: Dict[str, Dict[str, Any]] = {}
    for s in candidates:
        if s.failure_stage in INFRA_FAILURE_STAGES:
            # Infrastructure/engine failures are not the server's fault; keep its history untouched.
            continue
        prev = history_store.get(s.stable_id)
        if prev is None:
            prev_manifest = prev_servers_by_id.get(s.stable_id) or prev_servers_by_id.get(s.legacy_id)
            if prev_manifest is not None:
                prev = _seed_history_entry_from_server(prev_manifest, now_epoch)
            else:
                prev = {"window": "", "last_success": "", "last_seen_epoch": now_epoch, "first_seen": now_iso}
        prev_snapshot[s.stable_id] = dict(prev)
        passed_now = s.failure_stage == "passed"
        window = _update_history_window(str(prev.get("window") or ""), passed_now)
        stats = _window_stats(window)
        s.streak = stats["streak"]
        s.runs_seen = stats["runs_seen"]
        s.uptime_percent = stats["uptime_percent"]
        s.history_score = stats["history_score"]
        s.first_seen = str(prev.get("first_seen") or now_iso)
        s.last_success = now_iso if passed_now else str(prev.get("last_success") or "")
        s.last_seen = now_iso if passed_now else (str(prev.get("last_success") or prev.get("first_seen") or ""))
        history_store[s.stable_id] = {
            "window": window,
            "last_success": s.last_success,
            "last_seen_epoch": now_epoch,
            "first_seen": s.first_seen,
        }

    # Reliability-first ranking (12-check window uptime/history score before raw quality).
    passed.sort(key=lambda s: (
        1 if s.unstable else 0,
        -s.history_score,
        -s.uptime_percent,
        -s.streak,
        s.udp_loss_percent if s.udp_loss_percent is not None else 100.0,
        0 if s.nat_type == "full_cone" else (1 if s.nat_type == "unknown" else 2),
        s.bufferbloat_ms if s.bufferbloat_ms is not None else 9999.0,
        -(s.speed_mbps if s.speed_mbps is not None else 0.0),
        s.udp_jitter_ms if s.udp_jitter_ms is not None else 99999.0,
        s.udp_latency_ms if s.udp_latency_ms is not None else 99999.0,
    ))
    # Post-probe IP:Port dedupe: same endpoint can appear in several links
    # (different protocols/params); ranking already put the best working one
    # first, so only the best link per resolved IP:Port is kept.
    unique_passed: List[ServerEntry] = []
    seen_endpoints: Set[str] = set()
    for s in passed:
        endpoint_key = f"{(s.connect_ip or s.resolved_ip or s.host).strip().lower()}:{s.port}"
        if endpoint_key in seen_endpoints:
            continue
        seen_endpoints.add(endpoint_key)
        unique_passed.append(s)
    if len(unique_passed) != len(passed):
        print(f"[Dedupe] Removed {len(passed) - len(unique_passed)} duplicate IP:Port servers (after probing).")
    passed = unique_passed

    # Real dedupe by exit IP: two links behind the same exit must not both ship.
    unique_passed = []
    seen_exit_ips: Set[str] = set()
    for s in passed:
        if s.exit_ip and s.exit_ip in seen_exit_ips:
            continue
        if s.exit_ip:
            seen_exit_ips.add(s.exit_ip)
        unique_passed.append(s)
    if len(unique_passed) != len(passed):
        print(f"[Dedupe] Removed {len(passed) - len(unique_passed)} duplicate exit-IP servers.")
    passed = unique_passed
    if args.max_passed > 0 and len(passed) > args.max_passed:
        print(f"[Select] Keeping top {args.max_passed} of {len(passed)} ranked servers.")
        passed = passed[:args.max_passed]
    print(format_country_distribution(passed, "passed"))
    assign_clean_names(passed)

    # Optional short grace/watch merge for previously stable servers that failed
    # one quality check (never stage-1 UDP failures, fake proxies or engine issues).
    watch_records: List[Dict[str, Any]] = []
    if args.upload_firestore and passed:
        watch_seen_exit_ips = {s.exit_ip for s in passed if s.exit_ip}
        watch_seen_endpoints = {
            f"{(s.connect_ip or s.resolved_ip or s.host).strip().lower()}:{s.port}" for s in passed
        }
        watch_limit = min(WATCH_MAX_SERVERS, max(1, int(math.ceil(len(passed) * WATCH_MAX_RATIO))))
        watch_candidates = sorted(
            [s for s in candidates if s.failure_stage in WATCH_TRANSIENT_FAILURES],
            key=lambda s: -_window_stats(str(prev_snapshot.get(s.stable_id, {}).get("window") or ""))["passes"],
        )
        for s in watch_candidates:
            if watch_limit <= 0:
                break
            snap = prev_snapshot.get(s.stable_id)
            if not snap:
                continue
            before = _window_stats(str(snap.get("window") or ""))
            if before["runs_seen"] < 10 or before["passes"] < 10 or before["streak"] < 5:
                continue
            prev_srv = prev_servers_by_id.get(s.stable_id)
            if not isinstance(prev_srv, dict):
                continue
            if str(prev_srv.get("contract_version") or "") != CONTRACT_VERSION:
                continue
            if str(prev_srv.get("id") or "") != s.stable_id:
                continue
            last_success = str(snap.get("last_success") or prev_srv.get("last_success") or prev_srv.get("last_seen") or "")
            try:
                ls_dt = datetime.strptime(last_success, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            except Exception:
                continue
            age_hours = (now_utc - ls_dt).total_seconds() / 3600.0
            if age_hours < -0.1 or age_hours > WATCH_GRACE_HOURS:
                continue
            prev_endpoint = f"{str(prev_srv.get('host') or '').strip().lower()}:{int(prev_srv.get('port') or 0)}"
            if prev_endpoint in watch_seen_endpoints:
                continue
            exit_ip = str(prev_srv.get("exit_ip") or "")
            if exit_ip and exit_ip in watch_seen_exit_ips:
                continue
            rec = dict(prev_srv)
            after = _window_stats(_update_history_window(str(snap.get("window") or ""), False))
            rec["streak"] = after["streak"]
            rec["runs_seen"] = after["runs_seen"]
            rec["uptime_percent"] = after["uptime_percent"]
            rec["history_score"] = after["history_score"]
            rec["last_success"] = last_success
            rec["last_seen"] = str(prev_srv.get("last_seen") or last_success)
            rec["watch_only"] = True
            rec["watch_reason"] = s.failure_stage
            watch_records.append(rec)
            if exit_ip:
                watch_seen_exit_ips.add(exit_ip)
            watch_limit -= 1
        if watch_records:
            print(
                f"[History] Kept {len(watch_records)} stable server(s) in short grace/watch state "
                f"(last success <= {WATCH_GRACE_HOURS:g}h)."
            )

    source_counts: Dict[str, int] = {}
    output_servers: List[Dict[str, Any]] = []
    for s in passed:
        source_counts[s.source] = source_counts.get(s.source, 0) + 1
        output_servers.append({
            "id": s.stable_id,
            "contract_version": CONTRACT_VERSION,
            "config_hash": s.config_hash,
            "name": s.remark,
            "country": s.country,
            "country_code": s.country_code,
            "source": s.source,
            "source_label": source_label_for(s.source, s.source_label),
            "protocol": s.protocol,
            "host": s.host,
            "port": s.port,
            "link": s.raw_link,
            "exit_ip": s.exit_ip,
            "same_exit_ip": s.same_exit_ip,
            "exit_country": s.exit_country,
            "exit_country_code": s.exit_country_code,
            "http": {
                "status": s.http_status,
                "ttfb_ms": s.http_ttfb_ms,
                "tls_ms": s.tls_ms,
                "dns_ms": s.dns_ms,
            },
            "bufferbloat_ms": s.bufferbloat_ms,
            "nat_type": s.nat_type,
            "speed_mbps": s.speed_mbps,
            "services": s.services,
            "streak": s.streak,
            "history_score": s.history_score,
            "runs_seen": s.runs_seen,
            "uptime_percent": s.uptime_percent,
            "first_seen": s.first_seen,
            "last_seen": s.last_seen,
            "last_success": s.last_success,
            "udp": {
                "passed": True,
                "latency_ms": s.udp_latency_ms,
                "jitter_ms": s.udp_jitter_ms,
                "max_jitter_ms": s.udp_max_jitter_ms,
                "loss_percent": s.udp_loss_percent,
                "samples": s.udp_samples,
                "burst_sent": s.burst_sent,
                "burst_received": s.burst_received,
                "reverify_ok": s.reverify_ok,
                "unstable": s.unstable,
            },
        })
    for rec in watch_records:
        src = str(rec.get("source") or "FlareFeed")
        source_counts[src] = source_counts.get(src, 0) + 1
        output_servers.append(rec)

    payload: Dict[str, Any] = {
        "schema_version": 2,
        "contract_version": CONTRACT_VERSION,
        "total_runs": total_runs,
        "updated_at": now_iso,
        "updated_at_epoch_ms": int(now_utc.timestamp() * 1000),
        "scanner": "github-actions",
        "total_raw": len(raw_entries),
        "total_deduped": len(resolved_entries),
        "total_tcp_alive": len(tcp_alive),
        "total_scanned": len(candidates),
        "total_udp_passed": len(output_servers),
        "sources": source_counts,
        "servers": output_servers,
    }

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    print(f"[Output] Wrote {args.output} ({len(output_servers)} servers).")

    if args.upload_firestore:
        if len(output_servers) == 0:
            print("[Firestore][WARN] Skipping upload because 0 servers passed UDP (preserving previous DB list).")
            return 0
        allowed, gate_reasons = evaluate_health_gate(
            previous_published_count,
            len(output_servers),
            probe_attempts,
            engine_failures,
            force_publish=args.force_publish,
        )
        if not allowed:
            print("[HealthGate][WARN] Publish blocked; preserving previous Firestore list:")
            for reason in gate_reasons:
                print(f"[HealthGate][WARN]  - {reason}")
            if not args.force_publish:
                print("[HealthGate][WARN] Re-run manually with --force-publish / workflow input force_publish=true to override.")
            return 0
        if args.force_publish:
            print("[HealthGate] --force-publish supplied; bypassing health gate.")
        upload_to_firestore(
            payload,
            project_id=args.firebase_project,
            collection=args.firestore_collection,
            doc_id=args.firestore_doc,
        )
        # Persist history only after the atomic manifest publish succeeded.
        if history_store:
            save_history_store(
                args.firebase_project,
                args.firestore_collection,
                args.firestore_doc,
                history_store,
                now_iso,
            )

    return 0


if __name__ == "__main__":
    sys.exit(main())
