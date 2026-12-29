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
`vpngs/udp_servers_chunk_N` if the payload exceeds 850 KB) via REST API using
the `FIREBASE_SERVICE_ACCOUNT` secret. Never writes secrets to disk or logs.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import concurrent.futures
import hashlib
import ipaddress
import json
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
MIN_BURST_SPEED_MBPS = 1.0
BURST_SPEED_BYTES = 512 * 1024
BURST_SPEED_TIMEOUT_S = 10.0
HISTORY_SCORE_FULL_STREAK = 12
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
    services: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_cloudflare(self) -> bool:
        c = self.country.lower()
        r = self.remark.lower()
        h = self.host.lower()
        return c == "cloudflare" or "cloudflare" in r or "cloudflare" in h

    @property
    def stable_id(self) -> str:
        digest = hashlib.sha256(self.raw_link.encode("utf-8", errors="ignore")).hexdigest()[:16]
        return digest

    @property
    def requires_xray(self) -> bool:
        if self.protocol == "ssr":
            return True
        t = (self.params.get("type") or self.params.get("net") or "").lower()
        return t == "xhttp"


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
async def resolve_and_dedupe(entries: List[ServerEntry], dns_concurrency: int = 120) -> List[ServerEntry]:
    dns_cache: Dict[str, Optional[str]] = {}
    unique_domains: List[str] = []
    seen_domains: Set[str] = set()

    for e in entries:
        try:
            ipaddress.ip_address(e.host)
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
                if infos:
                    ip = infos[0][4][0]
                    dns_cache[domain] = ip if is_public_ip(ip) else None
                else:
                    dns_cache[domain] = None
            except Exception:
                dns_cache[domain] = None

    if unique_domains:
        print(f"[DNS] Resolving {len(unique_domains)} unique domains...")
        await asyncio.gather(*(_resolve_one(d) for d in unique_domains))

    deduped: List[ServerEntry] = []
    seen_ip_port: Set[str] = set()
    dropped_invalid_dns = 0
    dropped_dupes = 0

    for e in entries:
        if not e.resolved_ip:
            ip = dns_cache.get(e.host.lower())
            if not ip:
                dropped_invalid_dns += 1
                continue
            e.resolved_ip = ip
        key = f"{e.resolved_ip}:{e.port}"
        if key in seen_ip_port:
            dropped_dupes += 1
            continue
        seen_ip_port.add(key)
        deduped.append(e)

    print(
        f"[Dedupe] raw={len(entries)} -> unique_ip_port={len(deduped)} "
        f"(dropped invalid_dns={dropped_invalid_dns}, duplicates={dropped_dupes})"
    )
    return deduped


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

    async def _probe(e: ServerEntry) -> None:
        async with sem:
            t0 = time.perf_counter()
            try:
                fut = asyncio.open_connection(e.resolved_ip, e.port)
                reader, writer = await asyncio.wait_for(fut, timeout=timeout_s)
                e.tcp_latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                alive.append(e)
            except Exception:
                pass

    print(f"[TCP] Pre-filtering {len(tcp_candidates)} TCP endpoints (UDP-native bypassed: {len(udp_native)})...")
    t_start = time.perf_counter()
    await asyncio.gather(*(_probe(e) for e in tcp_candidates))
    elapsed = time.perf_counter() - t_start
    alive.sort(key=lambda e: e.tcp_latency_ms if e.tcp_latency_ms is not None else 999999.0)
    print(f"[TCP] Done in {elapsed:.1f}s: {len(alive)}/{len(tcp_candidates)} TCP-alive, {len(udp_native)} UDP-native")
    return alive, udp_native


# ---------------------------------------------------------------------------
# Config builders for sing-box / Xray local SOCKS5 probe
# ---------------------------------------------------------------------------
def build_singbox_outbound(e: ServerEntry) -> Optional[Dict[str, Any]]:
    p = e.params
    if e.protocol == "vless":
        if not p.get("uuid"):
            return None
        ob: Dict[str, Any] = {
            "type": "vless", "tag": "proxy",
            "server": e.host, "server_port": e.port,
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
        tr = _build_singbox_transport(p)
        if tr:
            ob["transport"] = tr
        return ob

    if e.protocol == "vmess":
        if not p.get("uuid"):
            return None
        ob = {
            "type": "vmess", "tag": "proxy",
            "server": e.host, "server_port": e.port,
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
        tr = _build_singbox_transport(p)
        if tr:
            ob["transport"] = tr
        return ob

    if e.protocol == "trojan":
        if not p.get("password"):
            return None
        ob = {
            "type": "trojan", "tag": "proxy",
            "server": e.host, "server_port": e.port,
            "password": p["password"],
            "tls": {
                "enabled": True,
                "server_name": p.get("sni") or p.get("host") or e.host,
                "insecure": p.get("allowInsecure") in ("1", "true") or p.get("insecure") in ("1", "true"),
            },
        }
        tr = _build_singbox_transport(p)
        if tr:
            ob["transport"] = tr
        return ob

    if e.protocol == "hysteria2":
        if not p.get("password"):
            return None
        return {
            "type": "hysteria2", "tag": "proxy",
            "server": e.host, "server_port": e.port,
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
            "server": e.host, "server_port": e.port,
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
            "server": e.host, "server_port": e.port,
            "method": p["method"],
            "password": p["password"],
        }

    if e.protocol == "socks5":
        ob = {
            "type": "socks", "tag": "proxy",
            "server": e.host, "server_port": e.port,
            "version": "5",
        }
        if p.get("username"):
            ob["username"] = p["username"]
            ob["password"] = p.get("password", "")
        return ob

    return None


def _build_singbox_transport(p: Dict[str, str]) -> Optional[Dict[str, Any]]:
    t = (p.get("type") or p.get("net") or "tcp").lower()
    if t == "ws":
        tr: Dict[str, Any] = {"type": "ws", "path": p.get("path") or "/"}
        if p.get("host"):
            tr["headers"] = {"Host": p["host"]}
        return tr
    if t == "grpc":
        return {"type": "grpc", "service_name": p.get("serviceName") or p.get("path") or ""}
    if t in ("httpupgrade", "h2", "http"):
        tr = {"type": "httpupgrade" if t == "httpupgrade" else "http", "path": p.get("path") or "/"}
        if p.get("host"):
            tr["host"] = p["host"] if t == "httpupgrade" else [p["host"]]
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

    ob: Dict[str, Any] = {"tag": "proxy", "protocol": e.protocol}
    if e.protocol == "vless":
        ob["settings"] = {"vnext": [{"address": e.host, "port": e.port, "users": [{"id": p["uuid"], "encryption": "none"}]}]}
    elif e.protocol == "vmess":
        ob["settings"] = {"vnext": [{"address": e.host, "port": e.port, "users": [{"id": p["uuid"], "alterId": 0, "security": p.get("security") or "auto"}]}]}
    else:
        ob["settings"] = {"servers": [{"address": e.host, "port": e.port, "password": p["password"]}]}

    sec = (p.get("security") or p.get("tls") or "none").lower()
    stream: Dict[str, Any] = {
        "network": (p.get("type") or p.get("net") or "tcp").lower(),
        "security": sec if sec in ("tls", "reality") else "none",
    }
    if stream["network"] == "xhttp":
        stream["xhttpSettings"] = {"path": p.get("path") or "/", "host": p.get("host") or "", "mode": p.get("mode") or "auto"}
    if sec == "tls":
        stream["tlsSettings"] = {"serverName": p.get("sni") or p.get("host") or e.host, "allowInsecure": True}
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


def fetch_exit_info(socks_port: int) -> Tuple[str, str]:
    """Real exit IP and country code observed from outside through the tunnel."""
    trace = http_via_socks(socks_port, "www.cloudflare.com", "/cdn-cgi/trace", scheme="https", timeout=5.0)
    if trace and trace["status"] == 200:
        text = trace["body"].decode("utf-8", errors="ignore")
        data: Dict[str, str] = {}
        for line in text.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                data[k.strip()] = v.strip()
        ip = data.get("ip", "")
        loc = data.get("loc", "").lower()
        if ip and loc and loc != "xx":
            return ip, loc
        if ip:
            # Cloudflare hides loc for some IPs; ask ip-api from the same exit.
            api = http_via_socks(socks_port, "ip-api.com", "/json/?fields=status,countryCode,country,query", timeout=4.0)
            if api and api["status"] == 200:
                try:
                    obj = json.loads(api["body"].decode("utf-8", errors="ignore"))
                    if obj.get("countryCode"):
                        return ip, str(obj["countryCode"]).lower()
                except Exception:
                    pass
            return ip, ""
    api = http_via_socks(socks_port, "ip-api.com", "/json/?fields=status,countryCode,country,query", timeout=4.0)
    if api and api["status"] == 200:
        try:
            obj = json.loads(api["body"].decode("utf-8", errors="ignore"))
            ip = str(obj.get("query") or "")
            cc = str(obj.get("countryCode") or "").lower()
            if ip:
                return ip, cc
        except Exception:
            pass
    return "", ""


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
        for dns_ip in ("1.1.1.1", "8.8.8.8"):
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


def measure_speed_and_bloat(
    socks_port: int, stun_ip: str, idle_latency_ms: Optional[float]
) -> Optional[Dict[str, Optional[float]]]:
    """Download ~512 KB through the tunnel and probe STUN latency while the
    download is running. Returns Mbps and bufferbloat (loaded RTT - idle RTT)."""
    result: Dict[str, Any] = {"speed_mbps": None, "bufferbloat_ms": None, "bloat_max_ms": None}
    host = "speed.cloudflare.com"
    path = f"/__down?bytes={BURST_SPEED_BYTES}"
    # Reader thread: only records bytes/elapsed, never touches the probe socket.
    state: Dict[str, Any] = {"bytes": 0, "elapsed": 0.0, "status": 0, "started": False, "done": False}

    def download() -> None:
        try:
            s = _socks5_open(socks_port, host, 443, timeout=6.0)
            try:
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
                header_end = -1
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
    socks_port: int, stun_targets: Sequence[Tuple[str, int]], stun_ip: str, idle_latency_ms: Optional[float]
) -> Optional[Dict[str, Any]]:
    # HTTP TTFB check: must open a real HTTP 204 through the tunnel.
    http_res = http_via_socks(socks_port, "cp.cloudflare.com", "/generate_204", timeout=5.0, max_bytes=4096)
    if not http_res or http_res["status"] != 204:
        return None
    # DNS must resolve through the tunnel (dead DNS breaks browsing/game launchers).
    dns_ms = check_dns_via_socks(socks_port)
    if dns_ms is None:
        return None
    # Full TLS handshake confirms encrypted connections work and are not throttled.
    tls_ms = measure_tls_handshake(socks_port)
    if tls_ms is None:
        return None
    exit_ip, exit_cc = fetch_exit_info(socks_port)
    nat_type = detect_nat_type(socks_port, stun_targets)
    services = check_services_via_socks(socks_port)
    speed_info = measure_speed_and_bloat(socks_port, stun_ip, idle_latency_ms)
    if not speed_info or speed_info["speed_mbps"] is None:
        return None
    if speed_info["speed_mbps"] < MIN_BURST_SPEED_MBPS:
        return None
    return {
        "http_status": http_res["status"],
        "http_ttfb_ms": http_res["ttfb_ms"],
        "dns_ms": dns_ms,
        "tls_ms": tls_ms,
        "bufferbloat_ms": speed_info["bufferbloat_ms"],
        "bloat_max_ms": speed_info["bloat_max_ms"],
        "exit_ip": exit_ip,
        "exit_country_code": exit_cc,
        "nat_type": nat_type,
        "speed_mbps": speed_info["speed_mbps"],
        "services": services,
    }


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


def probe_single_server(
    e: ServerEntry,
    singbox_bin: str,
    xray_bin: Optional[str],
    stun_ip: str,
    tmp_dir: str,
    stun_targets: Optional[Sequence[Tuple[str, int]]] = None,
) -> Optional[Dict[str, Any]]:
    socks_port = get_free_port()
    use_xray = e.requires_xray and xray_bin is not None
    if e.requires_xray and not use_xray:
        return None
    cfg = build_xray_config(e, socks_port) if use_xray else build_singbox_config(e, socks_port)
    if not cfg:
        return None

    cfg_path = os.path.join(tmp_dir, f"cfg_{socks_port}_{random.randint(1000,9999)}.json")
    proc: Optional[subprocess.Popen] = None
    try:
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump(cfg, f)
        cmd = [xray_bin, "run", "-c", cfg_path] if use_xray else [singbox_bin, "run", "-c", cfg_path]
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if not wait_for_port(socks_port, proc, timeout_s=2.8):
            return None
        res = socks5_udp_stun_probe(socks_port, stun_ip, stun_port=STUN_PORT)
        if not res:
            return None
        extras = run_post_udp_checks(
            socks_port, stun_targets or [(stun_ip, STUN_PORT)], stun_ip, res.get("latency_ms")
        )
        if not extras:
            return None
        res.update(extras)
        return res
    except Exception:
        return None
    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=1.5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        try:
            if os.path.exists(cfg_path):
                os.remove(cfg_path)
        except Exception:
            pass


def assign_clean_names(servers: List[ServerEntry]) -> None:
    counters: Dict[str, int] = {}
    for s in servers:
        label = s.country or (s.country_code.upper() if s.country_code else "Global")
        idx = counters.get(label, 0) + 1
        counters[label] = idx
        if not s.remark or s.host in s.remark:
            s.remark = f"{label} • #{idx:02d}"


# ---------------------------------------------------------------------------
# Cloud Firestore Upload (Service Account OAuth2 + automatic <900 KB chunking)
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


def _firestore_read_prev_chunk_count(base_url: str, collection: str, doc_id: str, headers: Dict[str, str]) -> int:
    try:
        resp = requests.get(
            f"{base_url}/{collection}/{doc_id}?mask.fieldPaths=chunk_count",
            headers=headers,
            timeout=15,
        )
        if resp.status_code != 200:
            return 0
        fields = resp.json().get("fields") or {}
        raw = (fields.get("chunk_count") or {}).get("integerValue")
        return int(raw) if raw is not None else 0
    except Exception:
        return 0


def _firestore_delete_doc(base_url: str, collection: str, doc_id: str, headers: Dict[str, str]) -> None:
    try:
        requests.delete(f"{base_url}/{collection}/{doc_id}", headers=headers, timeout=15)
    except Exception:
        pass


def load_previous_history(
    project_id: str,
    collection: str = "vpngs",
    doc_id: str = "udp_servers",
) -> Tuple[Dict[str, Dict[str, Any]], int]:
    """Read the previous run's server list from Firestore and return
    (id -> history dict, previous total runs). Old lists without history count as 1."""
    try:
        headers, sa_project_id = _get_firestore_auth_headers()
        effective_project = (project_id or sa_project_id or DEFAULT_FIREBASE_PROJECT_ID).strip()
        base_url = f"https://firestore.googleapis.com/v1/projects/{effective_project}/databases/(default)/documents"
        resp = requests.get(f"{base_url}/{collection}/{doc_id}", headers=headers, timeout=20)
        if resp.status_code != 200:
            return {}, 0
        fields = resp.json().get("fields") or {}
        def read_str(key: str) -> str:
            return str((fields.get(key) or {}).get("stringValue") or "")
        try:
            prev_total_runs = int((fields.get("total_runs") or {}).get("integerValue") or 0)
        except (TypeError, ValueError):
            prev_total_runs = 0
        prev_updated_at = read_str("updated_at")
        payload_json = read_str("payload_json")
        chunk_count = int((fields.get("chunk_count") or {}).get("integerValue") or 0)
        servers: List[Dict[str, Any]] = []
        if payload_json:
            servers = json.loads(payload_json)
        elif chunk_count > 0:
            for idx in range(chunk_count):
                ch = requests.get(
                    f"{base_url}/{collection}/{doc_id}_chunk_{idx}", headers=headers, timeout=20
                )
                if ch.status_code != 200:
                    continue
                ch_fields = ch.json().get("fields") or {}
                chunk_json = str((ch_fields.get("payload_json") or {}).get("stringValue") or "")
                if chunk_json:
                    servers.extend(json.loads(chunk_json))
        history: Dict[str, Dict[str, Any]] = {}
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
            history[sid] = {
                "streak": streak,
                "runs_seen": runs_seen,
                "first_seen": first_seen,
                "last_seen": last_seen,
            }
        if prev_total_runs <= 0:
            # Legacy manifest without total_runs: infer a safe lower bound.
            prev_total_runs = max_runs_seen
        print(f"[History] Loaded history for {len(history)} previous servers (runs={prev_total_runs}).")
        return history, prev_total_runs
    except Exception as exc:
        print(f"[History][WARN] Could not read previous history: {exc.__class__.__name__}")
        return {}, 0


def upload_to_firestore(
    payload: Dict[str, Any],
    project_id: str,
    collection: str = "vpngs",
    doc_id: str = "udp_servers",
) -> None:
    headers, sa_project_id = _get_firestore_auth_headers()
    effective_project = (project_id or sa_project_id or DEFAULT_FIREBASE_PROJECT_ID).strip()
    base_url = f"https://firestore.googleapis.com/v1/projects/{effective_project}/databases/(default)/documents"

    prev_chunks = _firestore_read_prev_chunk_count(base_url, collection, doc_id, headers)

    servers: List[Dict[str, Any]] = payload["servers"]
    single_json = json.dumps(servers, ensure_ascii=False, separators=(",", ":"))
    single_bytes = len(single_json.encode("utf-8"))

    manifest: Dict[str, Any] = {
        "schema_version": int(payload.get("schema_version", 2)),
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
    }

    if single_bytes <= MAX_FIRESTORE_PAYLOAD_BYTES:
        manifest["chunk_count"] = 0
        manifest["payload_json"] = single_json
        print(
            f"[Firestore] Uploading {len(servers)} servers in 1 document "
            f"({collection}/{doc_id}, {single_bytes / 1024.0:.1f} KB)..."
        )
        _firestore_patch_doc(base_url, collection, doc_id, manifest, headers)
        new_chunks = 0
    else:
        chunks = _chunk_servers(servers, MAX_FIRESTORE_PAYLOAD_BYTES)
        new_chunks = len(chunks)
        print(
            f"[Firestore] Payload is {single_bytes / 1024.0:.1f} KB (> {MAX_FIRESTORE_PAYLOAD_BYTES // 1024} KB); "
            f"splitting into {new_chunks} chunk docs..."
        )
        # Write chunks BEFORE updating the manifest so clients never read a broken state.
        for idx, chunk_json in enumerate(chunks):
            chunk_doc_id = f"{doc_id}_chunk_{idx}"
            _firestore_patch_doc(
                base_url,
                collection,
                chunk_doc_id,
                {
                    "chunk_index": idx,
                    "updated_at": payload["updated_at"],
                    "payload_json": chunk_json,
                },
                headers,
            )
            print(f"[Firestore] Uploaded {collection}/{chunk_doc_id} ({len(chunk_json.encode('utf-8')) / 1024.0:.1f} KB).")
        manifest["chunk_count"] = new_chunks
        manifest["payload_json"] = ""
        _firestore_patch_doc(base_url, collection, doc_id, manifest, headers)

    # Best-effort cleanup of stale chunk documents if chunk_count shrank.
    if prev_chunks > new_chunks:
        for idx in range(new_chunks, prev_chunks):
            _firestore_delete_doc(base_url, collection, f"{doc_id}_chunk_{idx}", headers)
        print(f"[Firestore] Cleaned up {prev_chunks - new_chunks} stale chunk document(s).")

    print(f"[Firestore] Upload succeeded to {effective_project}/{collection}/{doc_id} (chunks={new_chunks}).")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> int:
    parser = argparse.ArgumentParser(description="VPNGS Centralized UDP Scanner")
    parser.add_argument("--singbox", default=shutil.which("sing-box") or "sing-box")
    parser.add_argument("--xray", default=shutil.which("xray") or "")
    parser.add_argument("--output", default="servers-udp.json")
    parser.add_argument("--max-udp-candidates", type=int, default=450)
    parser.add_argument("--max-passed", type=int, default=250)
    parser.add_argument("--udp-workers", type=int, default=16)
    parser.add_argument("--tcp-timeout", type=float, default=1.8)
    parser.add_argument("--tcp-concurrency", type=int, default=350)
    parser.add_argument("--upload-firestore", action="store_true")
    parser.add_argument("--firebase-project", default=os.environ.get("FIREBASE_PROJECT_ID", DEFAULT_FIREBASE_PROJECT_ID))
    parser.add_argument("--firestore-collection", default="vpngs")
    parser.add_argument("--firestore-doc", default="udp_servers")
    args = parser.parse_args()

    if not shutil.which(args.singbox) and not os.path.isfile(args.singbox):
        print(f"[ERROR] sing-box binary not found: {args.singbox}", file=sys.stderr)
        return 2
    xray_bin = args.xray if (args.xray and (shutil.which(args.xray) or os.path.isfile(args.xray))) else None
    print(f"[Init] sing-box={args.singbox}, xray={xray_bin or 'not-found'}")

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

    deduped = asyncio.run(resolve_and_dedupe(raw_entries))
    if not deduped:
        print("[ERROR] Zero entries survived DNS validation & IP:Port deduplication.", file=sys.stderr)
        return 5

    tcp_alive, udp_native = asyncio.run(
        tcp_prefilter(deduped, timeout_s=args.tcp_timeout, concurrency=args.tcp_concurrency)
    )

    # Interleave UDP-native + fastest TCP-alive with source diversity
    candidates: List[ServerEntry] = []
    seen_ids: Set[str] = set()
    by_source: Dict[str, List[ServerEntry]] = {}
    for e in (udp_native + tcp_alive):
        by_source.setdefault(e.source, []).append(e)
    round_idx = 0
    while len(candidates) < args.max_udp_candidates:
        added = False
        for src in list(by_source.keys()):
            bucket = by_source.get(src)
            if bucket and round_idx < len(bucket):
                item = bucket[round_idx]
                if item.stable_id not in seen_ids:
                    seen_ids.add(item.stable_id)
                    candidates.append(item)
                    added = True
                    if len(candidates) >= args.max_udp_candidates:
                        break
        if not added:
            break
        round_idx += 1

    print(f"[UDP] Probing {len(candidates)} candidates with {args.udp_workers} workers (cap={args.max_passed} passed)...")
    passed: List[ServerEntry] = []
    t_udp = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix="vpngs_udp_") as tmp_dir:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.udp_workers) as ex:
            future_map = {
                ex.submit(probe_single_server, srv, args.singbox, xray_bin, stun_ip, tmp_dir, stun_targets): srv
                for srv in candidates
            }
            done = 0
            for fut in concurrent.futures.as_completed(future_map):
                done += 1
                srv = future_map[fut]
                try:
                    res = fut.result()
                except Exception:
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
                    srv.exit_ip = res.get("exit_ip") or ""
                    srv.exit_country_code = (res.get("exit_country_code") or "").lower()
                    srv.exit_country = COUNTRY_NAMES.get(srv.exit_country_code, srv.exit_country_code.upper())
                    # Prefer the real exit country over the name/remark guess.
                    if srv.exit_country_code:
                        srv.country_code = srv.exit_country_code
                        srv.country = srv.exit_country
                    srv.http_status = res.get("http_status")
                    srv.http_ttfb_ms = res.get("http_ttfb_ms")
                    srv.dns_ms = res.get("dns_ms")
                    srv.tls_ms = res.get("tls_ms")
                    srv.bufferbloat_ms = res.get("bufferbloat_ms")
                    srv.nat_type = res.get("nat_type") or "unknown"
                    srv.speed_mbps = res.get("speed_mbps")
                    srv.services = res.get("services") or {}
                    passed.append(srv)
                if done % 50 == 0 or done == len(candidates):
                    print(f"[UDP] Progress: {done}/{len(candidates)} checked, {len(passed)} passed")
                if len(passed) >= args.max_passed:
                    for pending_fut in future_map:
                        pending_fut.cancel()
                    break

    print(f"[UDP] Finished in {time.perf_counter() - t_udp:.1f}s: {len(passed)} passed out of {len(candidates)} probed.")

    # Prioritize stability before upload: stable -> full cone -> lowest loss
    # -> fastest burst speed -> lowest avg jitter -> lowest latency.
    passed.sort(key=lambda s: (
        1 if s.unstable else 0,
        0 if s.nat_type == "full_cone" else (1 if s.nat_type == "unknown" else 2),
        s.udp_loss_percent if s.udp_loss_percent is not None else 100.0,
        -s.uptime_percent,
        s.bufferbloat_ms if s.bufferbloat_ms is not None else 9999.0,
        -(s.speed_mbps if s.speed_mbps is not None else 0.0),
        s.udp_jitter_ms if s.udp_jitter_ms is not None else 99999.0,
        s.udp_latency_ms if s.udp_latency_ms is not None else 99999.0,
    ))
    # Real dedupe by exit IP: two links behind the same exit must not both ship.
    unique_passed: List[ServerEntry] = []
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
    assign_clean_names(passed)

    prev_history: Dict[str, Dict[str, Any]] = {}
    prev_total_runs = 0
    if args.upload_firestore:
        prev_history, prev_total_runs = load_previous_history(
            args.firebase_project, args.firestore_collection, args.firestore_doc
        )
    total_runs = prev_total_runs + 1
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for s in passed:
        prev = prev_history.get(s.stable_id) or {}
        s.streak = int(prev.get("streak", 0)) + 1
        s.runs_seen = int(prev.get("runs_seen", 0)) + 1
        s.first_seen = str(prev.get("first_seen") or now_iso)
        s.last_seen = now_iso
        s.uptime_percent = round(min(100.0, (s.runs_seen / max(1, total_runs)) * 100.0), 1)
        s.history_score = round(min(1.0, s.streak / HISTORY_SCORE_FULL_STREAK), 3)

    source_counts: Dict[str, int] = {}
    output_servers: List[Dict[str, Any]] = []
    for s in passed:
        source_counts[s.source] = source_counts.get(s.source, 0) + 1
        output_servers.append({
            "id": s.stable_id,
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

    now_utc = datetime.now(timezone.utc)
    payload: Dict[str, Any] = {
        "schema_version": 2,
        "total_runs": total_runs,
        "updated_at": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "updated_at_epoch_ms": int(now_utc.timestamp() * 1000),
        "scanner": "github-actions",
        "total_raw": len(raw_entries),
        "total_deduped": len(deduped),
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
        upload_to_firestore(
            payload,
            project_id=args.firebase_project,
            collection=args.firestore_collection,
            doc_id=args.firestore_doc,
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
