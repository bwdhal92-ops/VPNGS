# ... existing code ...
CLASH_YAML_MIRRORS = [
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/clash.yaml",
    "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/clash.yaml",
    "https://gh-proxy.com/https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/clash.yaml",
]

EXTRA_SOURCES: List[Tuple[str, str, List[str]]] = [
    ("MatinAll", "VPNGS 6", [
        "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt",
        "https://cdn.jsdelivr.net/gh/MatinGhanbari/v2ray-configs@main/subscriptions/v2ray/all_sub.txt",
    ]),
    ("MatinSuper", "VPNGS 6", [
        "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/super-sub.txt",
        "https://cdn.jsdelivr.net/gh/MatinGhanbari/v2ray-configs@main/subscriptions/v2ray/super-sub.txt",
    ]),
    ("MatinVless", "VPNGS 6", [
        "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/vless.txt",
    ]),
    ("MatinVmess", "VPNGS 6", [
        "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/vmess.txt",
    ]),
    ("MatinTrojan", "VPNGS 6", [
        "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/trojan.txt",
    ]),
    ("MatinHy2", "VPNGS 6", [
        "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/hysteria2.txt",
    ]),
    ("MatinSS", "VPNGS 6", [
        "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/ss.txt",
    ]),
    ("BarryFarAll", "VPNGS 7", [
        "https://raw.githubusercontent.com/barry-far/V2ray-config/main/All_Configs_Sub.txt",
        "https://cdn.jsdelivr.net/gh/barry-far/V2ray-config@main/All_Configs_Sub.txt",
    ]),
    ("BarryFarB64", "VPNGS 7", [
        "https://raw.githubusercontent.com/barry-far/V2ray-config/main/All_Config_base64_Sub.txt",
    ]),
    ("BarryFarSub1", "VPNGS 7", [
        "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub1.txt",
    ]),
    ("BarryFarSub2", "VPNGS 7", [
        "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub2.txt",
    ]),
    ("BarryFarSub3", "VPNGS 7", [
        "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub3.txt",
    ]),
    ("Au1rxxAll", "VPNGS 2", [
        "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt",
        "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/v2ray-base64.txt",
    ]),
    ("T3stAccAll", "VPNGS 8", [
        "https://raw.githubusercontent.com/T3stAcc/V2Ray/main/All_Configs_Sub.txt",
        "https://cdn.jsdelivr.net/gh/T3stAcc/V2Ray@main/All_Configs_Sub.txt",
    ]),
    ("Mahdibland", "VPNGS 9", [
        "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
        "https://cdn.jsdelivr.net/gh/mahdibland/V2RayAggregator@master/sub/sub_merge.txt",
    ]),
    ("MahdiblandB64", "VPNGS 9", [
        "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge_base64.txt",
    ]),
    ("EpodoniosAll", "VPNGS 10", [
        "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt",
        "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_base64_Sub.txt",
    ]),
    ("EpodoniosVmess", "VPNGS 10", [
        "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vmess.txt",
    ]),
    ("EpodoniosSS", "VPNGS 10", [
        "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/ss.txt",
    ]),
    ("EpodoniosSSR", "VPNGS 10", [
        "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/ssr.txt",
    ]),
    ("EpodoniosSub1", "VPNGS 10", [
        "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Sub1.txt",
    ]),
    ("EpodoniosSub2", "VPNGS 10", [
        "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Sub2.txt",
    ]),
    ("EpodoniosSub3", "VPNGS 10", [
        "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Sub3.txt",
    ]),
    ("EpodoniosSub4", "VPNGS 10", [
        "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Sub4.txt",
    ]),
    ("EpodoniosSub5", "VPNGS 10", [
        "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Sub5.txt",
    ]),
    ("EpodoniosSub6", "VPNGS 10", [
        "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Sub6.txt",
    ]),
    ("EpodoniosSub7", "VPNGS 10", [
        "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Sub7.txt",
    ]),
    ("EpodoniosSub8", "VPNGS 10", [
        "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Sub8.txt",
    ]),
    ("EpodoniosSub9", "VPNGS 10", [
        "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Sub9.txt",
    ]),
    ("EpodoniosSub11", "VPNGS 10", [
        "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Sub11.txt",
    ]),
    ("EpodoniosSub12", "VPNGS 10", [
        "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Sub12.txt",
    ]),
    ("SoroushVless", "VPNGS 11", [
        "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/vless",
    ]),
    ("SoroushVmess", "VPNGS 11", [
        "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/vmess",
    ]),
    ("SoroushTrojan", "VPNGS 11", [
        "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/trojan",
    ]),
    ("SoroushSS", "VPNGS 11", [
        "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/shadowsocks",
    ]),
    ("YebekheMix", "VPNGS 12", [
        "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/mix",
    ]),
    ("Aiboboxx", "VPNGS 13", [
        "https://raw.githubusercontent.com/aiboboxx/v2rayfree/main/v2",
    ]),
    ("AliilaPro", "VPNGS 14", [
        "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/sub.txt",
    ]),
    ("CrackBest", "VPNGS 15", [
        "https://raw.githubusercontent.com/crackbest/V2ray-Config/main/config.txt",
    ]),
    ("SnakeM982", "VPNGS 16", [
        "https://raw.githubusercontent.com/snakem982/proxypool/main/source/v2ray.txt",
    ]),
    ("V2rayConfigsPool", "VPNGS 17", [
        "https://raw.githubusercontent.com/V2RAYCONFIGSPOOL/V2RAY_SUB/main/v2ray_configs.txt",
    ]),
    ("NiREvilVless", "VPNGS 18", [
        "https://raw.githubusercontent.com/NiREvil/vless/main/sub/vless_nodes.txt",
    ]),
    ("NiREvilSub", "VPNGS 18", [
        "https://raw.githubusercontent.com/NiREvil/vless/main/sub/SSTime",
    ]),
    ("SoliSpiritAll", "VPNGS 19", [
        "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/all_configs.txt",
    ]),
    ("SoliSpiritVless", "VPNGS 19", [
        "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/vless.txt",
    ]),
    ("SoliSpiritVmess", "VPNGS 19", [
        "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/vmess.txt",
    ]),
    ("SoliSpiritTrojan", "VPNGS 19", [
        "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/trojan.txt",
    ]),
    ("SoliSpiritSS", "VPNGS 19", [
        "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/shadowsocks.txt",
    ]),
    ("MrPooyaX", "VPNGS 20", [
        "https://raw.githubusercontent.com/MrPooyaX/VpnsFucking/main/Shenzo.txt",
    ]),
    ("Miladtahanian", "VPNGS 21", [
        "https://raw.githubusercontent.com/miladtahanian/V2RayCFGDumper/main/config.txt",
    ]),
    ("Hamed1124", "VPNGS 22", [
        "https://raw.githubusercontent.com/hamed1124/port-based-v2ray-configs/main/sub/vless.txt",
    ]),
    ("FreeFQ", "VPNGS 23", [
        "https://raw.githubusercontent.com/freefq/free/master/v2",
    ]),
    ("Pawdroid", "VPNGS 24", [
        "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
    ]),
    ("Jsnzkpg", "VPNGS 25", [
        "https://raw.githubusercontent.com/Jsnzkpg/Jsnzkpg/Jsnzkpg/Jsnzkpg",
    ]),
    ("Argh94", "VPNGS 26", [
        "https://raw.githubusercontent.com/Argh94/V2RayAutoConfig/main/configs/Vless.txt",
    ]),
    ("MahsaNetConfig", "VPNGS 27", [
        "https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/main/mci/sub_1.txt",
        "https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/main/mtn/sub_1.txt",
    ]),
    ("KavehV2ray", "VPNGS 28", [
        "https://raw.githubusercontent.com/lagzian/SS-Collector/main/mix_clash.yaml",
    ]),
    ("V2raySE", "VPNGS 29", [
        "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list_raw.txt",
        "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.txt",
    ]),
    ("MfuuSub", "VPNGS 30", [
        "https://raw.githubusercontent.com/mfuu/v2ray/master/v2ray",
    ]),
    ("RayanConfig", "VPNGS 31", [
        "https://raw.githubusercontent.com/Rayan-Config/C-Sub/main/configs/proxy.txt",
    ]),
    ("YebekheXrayB64", "VPNGS 32", [
        "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/base64/mix",
    ]),
    ("AzadiV2ray", "VPNGS 33", [
        "https://raw.githubusercontent.com/AzadNetCH/Clash/main/Azadi.txt",
    ]),
    ("Ermiya", "VPNGS 34", [
        "https://raw.githubusercontent.com/ermiya/v2ray-configs/main/All_Configs_Sub.txt",
    ]),
    ("Coldwater", "VPNGS 35", [
        "https://raw.githubusercontent.com/coldwater-10/V2Ray-Config-By-EbraSha/main/All_Configs_Sub.txt",
    ]),
]

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) VPNGS-CloudScanner/1.0"
# ... existing code ...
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
        extra_futs = [
            (name, label, ex.submit(fetch_first_mirror, mirrors, f"{label} {name}", 25))
            for name, label, mirrors in EXTRA_SOURCES
        ]

        flare_body = "\n".join(x.strip() for x in (fut_fast.result(), fut_top.result()) if x)
# ... existing code ...
        epro_raw = fut_epro.result()
        if epro_raw:
            epro_dec = decode_subscription_body(epro_raw)
            if epro_dec:
                chunks.append(f"# SOURCE: EPro\n{epro_dec.strip()}")

        for name, label, fut in extra_futs:
            raw = fut.result()
            if not raw:
                continue
            dec = decode_subscription_body(raw)
            if dec:
                chunks.append(f"# SOURCE: {name} | {label}\n{dec.strip()}")

    return "\n".join(chunks)
# ... existing code ...
