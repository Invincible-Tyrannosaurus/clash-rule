#!/usr/bin/env python3
"""家庭 eSIM Wi-Fi Calling 四件套只读对账与上游 IP 漂移巡检（2026-12-27）。

纯只读检查（不修改任何设备配置、不打印任何密钥或密码）：
1. ROS 主路由（192.168.3.4）：to-proxy-dst 地址列表 + to-proxy 路由表；
2. 代理机（192.168.3.1）：/etc/nftables.conf 持久化 + 运行态 proxy_dst；
3. 代理机 MosDNS：/etc/mosdns/rule/hosts_custom.txt + 实测 dig A（单 IP 锁定）+ dig AAAA（应为空/屏蔽防 IPv6 绕过）；
4. 公网上游 DNS 漂移比对：dig @1.1.1.1 / @8.8.8.8 核对固定单 IP 是否仍在运营商现役记录中；
5. 代理机 Mihomo：目标策略组类型（需 select 锁单出口，禁 url-test/fallback 乱跳）、当前节点在线与 UDP 支持、fail-closed 检查。
"""
import json
import os
import re
import subprocess
import sys

SSH_KEY = os.path.expanduser("~/.ssh/id_pve")
PROXY_HOST = "192.168.3.1"

# 需走四件套纯 IP 引流的 3 家海外封锁型 eSIM
PROXY_EPDG = [
    {
        "name": "英国 VOXI (Vodafone UK)",
        "domains": ["epdg.epc.mnc015.mcc234.pub.3gppnetwork.org", "epdg.vodafone.co.uk"],
        "ip": "88.82.11.221",
        "group": "🏡 英卡住宅",
        "must_not_direct": True,
    },
    {
        "name": "菲律宾 Smart",
        "domains": ["epdg.epc.mnc003.mcc515.pub.3gppnetwork.org"],
        "ip": "203.87.172.185",
        "group": "📱 Smart通话",
        "must_not_direct": True,
    },
    {
        "name": "奥地利 yesss! (A1)",
        "domains": [
            "epdg.epc.mnc001.mcc232.pub.3gppnetwork.org",
            "epdg.epc.mnc012.mcc232.pub.3gppnetwork.org",
        ],
        "ip": "188.21.252.238",
        "group": "📱 保号卡",
        "must_not_direct": False,  # 按需切换，平时允许直连
    },
]

# 直连型 eSIM（检查本身 + 上游 CNAME 落地别名在 .1 MosDNS 下均返回真实 IP 且 AAAA 为空，防假 IP 误劫持）
DIRECT_EPDG = [
    ("美国 Red Pocket (AT&T 3gpp)", "epdg.epc.mnc410.mcc310.pub.3gppnetwork.org"),
    ("美国 Red Pocket (AT&T 直域)", "epdg.epc.att.net"),
    ("美国 Red Pocket (AT&T CNAME)", "epdg.epc.att-idns.net"),
    ("美国 Red Pocket (T-Mobile)", "epdg.epc.mnc260.mcc310.pub.3gppnetwork.org"),
    ("美国 Verizon / CDMAV", "wo.vzwwo.com"),
    ("新西兰 One NZ", "epdg.epc.mnc001.mcc530.pub.3gppnetwork.org"),
]

REMOTE_AUDIT_PY = r"""
import base64, json, re, ssl, subprocess, urllib.request

out = {"ros_al": [], "ros_routes": [], "nft_live": "", "nft_file": "", "hosts": "", "proxies": {}, "providers": {}}

# 1. ROS read-only REST check (reads /etc/rospanel/env in memory, never prints secrets)
env = {}
for line in open("/etc/rospanel/env", encoding="utf-8"):
    if "=" in line and not line.strip().startswith("#"):
        k, v = line.strip().split("=", 1)
        env[k.strip()] = v.strip().strip("'\"")
ru, rp = env.get("ROS_USER", ""), env.get("ROS_PASS", "")
rurl = env.get("ROS_URL", "https://192.168.3.4").rstrip("/")
if not rurl.endswith("/rest"):
    rurl += "/rest"
if ru and rp:
    tok = base64.b64encode(f"{ru}:{rp}".encode()).decode()
    ctx = ssl._create_unverified_context()
    hdr = {"Authorization": f"Basic {tok}"}
    for key, ep in (("ros_al", "ip/firewall/address-list"), ("ros_routes", "ip/route")):
        raw = urllib.request.urlopen(urllib.request.Request(f"{rurl}/{ep}", headers=hdr), timeout=6, context=ctx).read().decode("utf-8", errors="replace")
        out[key] = json.loads(raw)

# 2. nftables & hosts_custom
out["nft_live"] = subprocess.check_output(["nft", "list", "set", "inet", "proxy106", "proxy_dst"], text=True)
out["nft_file"] = open("/etc/nftables.conf", encoding="utf-8").read()
out["hosts"] = open("/etc/mosdns/rule/hosts_custom.txt", encoding="utf-8").read()

# 3. Mihomo proxies & providers
cfg = open("/etc/mihomo/config.yaml", encoding="utf-8").read()
m = re.search(r"^secret:\s*['\"]?([^'\"\s#]+)", cfg, re.M)
sec = m.group(1) if m else ""
mhdr = {"Authorization": f"Bearer {sec}"} if sec else {}
out["proxies"] = json.loads(urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:9090/proxies", headers=mhdr), timeout=5).read().decode()).get("proxies", {})
out["rules"] = json.loads(urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:9090/rules", headers=mhdr), timeout=5).read().decode()).get("rules", [])
provs = json.loads(urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:9090/providers/proxies", headers=mhdr), timeout=5).read().decode()).get("providers", {})
node_udp = {}
for p in provs.values():
    for nd in p.get("proxies", []):
        node_udp[nd.get("name", "")] = nd.get("udp")
out["node_udp"] = node_udp

print(json.dumps(out, ensure_ascii=False))
"""


def dig(domain: str, server: str, qtype: str = "A") -> list[str]:
    try:
        res = subprocess.check_output(
            ["dig", "+short", "+time=3", "+tries=1", qtype, domain, f"@{server}"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip().splitlines()
        return [x.strip() for x in res if re.match(r"^\d+\.\d+\.\d+\.\d+$", x.strip()) or (qtype == "AAAA" and ":" in x)]
    except Exception:
        return []


def dig_cnames(domain: str, server: str) -> list[str]:
    try:
        res = subprocess.check_output(
            ["dig", "+short", "+time=3", "+tries=1", "A", domain, f"@{server}"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip().splitlines()
        return [x.strip().rstrip(".") for x in res if x.strip() and not re.match(r"^\d+\.\d+\.\d+\.\d+$", x.strip())]
    except Exception:
        return []


def resolve_exit(proxies: dict, grp: str, depth: int = 0) -> tuple[str, list[str]]:
    if depth > 8 or grp not in proxies:
        return grp, [grp]
    now = proxies[grp].get("now")
    if not now:
        return grp, [grp]
    leaf, chain = resolve_exit(proxies, now, depth + 1)
    return leaf, [grp] + chain


def main() -> int:
    raw = subprocess.check_output(
        ["ssh", "-i", SSH_KEY, "-o", "ConnectTimeout=6", f"root@{PROXY_HOST}", "python3", "-"],
        input=REMOTE_AUDIT_PY,
        text=True,
    )
    data = json.loads(raw)

    ros_al = {x.get("address") for x in data["ros_al"] if x.get("list") == "to-proxy-dst" and x.get("disabled") != "true"}
    ros_rt = {
        x.get("dst-address")
        for x in data["ros_routes"]
        if x.get("routing-table") == "to-proxy" and x.get("disabled") != "true" and x.get("gateway") == PROXY_HOST
    }
    nft_live = data["nft_live"]
    nft_file = data["nft_file"]
    hosts_txt = data["hosts"]
    proxies = data["proxies"]
    rules_list = data.get("rules", [])
    node_udp = data["node_udp"]

    fails = 0
    warns = 0

    print("=== 家庭 eSIM Wi-Fi Calling 四件套对账报告 ===")
    for item in PROXY_EPDG:
        name, ip, grp = item["name"], item["ip"], item["group"]
        issues = []
        notes = []

        if ip not in ros_al:
            issues.append(f"ROS to-proxy-dst 缺少 {ip}")
        if f"{ip}/32" not in ros_rt:
            issues.append(f"ROS to-proxy 路由缺少 {ip}/32 -> {PROXY_HOST}")
        if ip not in nft_live:
            issues.append(f".1 运行态 nft proxy_dst 缺少 {ip}")
        if ip not in nft_file:
            issues.append(f".1 /etc/nftables.conf 缺少 {ip}")

        for dom in item["domains"]:
            if not re.search(rf"^\s*{re.escape(dom)}\s+{re.escape(ip)}\b", hosts_txt, re.M):
                issues.append(f"MosDNS hosts_custom.txt 缺少 {dom} -> {ip}")
            lan_a = dig(dom, PROXY_HOST, "A")
            lan_aaaa = dig(dom, PROXY_HOST, "AAAA")
            if lan_a != [ip]:
                issues.append(f"局域网 DNS {dom} 解析为 {lan_a}，预期单 IP [{ip}]")
            if lan_aaaa:
                issues.append(f"局域网 DNS {dom} 返回了 AAAA {lan_aaaa}（可能绕过 IPv4 白名单）")
            # 上游漂移检查（仅首个标准 3gpp 域名）
            if dom.endswith("pub.3gppnetwork.org"):
                up_a = dig(dom, "1.1.1.1", "A") or dig(dom, "8.8.8.8", "A")
                if not up_a:
                    notes.append(f"上游公网 DNS 未查到 {dom}（可能网络超时）")
                    warns += 1
                elif ip not in up_a:
                    issues.append(f"上游 DNS IP 漂移！{dom} 公网现为 {up_a}，不含固定 IP {ip}")

        gobj = proxies.get(grp)
        if not gobj:
            issues.append(f"Mihomo 缺少策略组 {grp}")
        else:
            gtype = gobj.get("type", "")
            all_m = gobj.get("all") or []
            if gtype != "Selector":
                issues.append(f"策略组 {grp} 类型为 {gtype}（VoWiFi 必须为 Selector 固定单出口）")
            if not all_m or all_m == ["COMPATIBLE"]:
                issues.append(f"策略组 {grp} 成员为空或退化为 COMPATIBLE（可能 filter 节点改名）")
            leaf, chain = resolve_exit(proxies, grp)
            if item["must_not_direct"] and leaf in ("DIRECT", "REJECT", "REJECT-DROP", "COMPATIBLE"):
                issues.append(f"策略组 {grp} 出口落到了 {leaf}（必须 fail-closed 走海外节点）")
            elif leaf not in ("DIRECT", "REJECT", "REJECT-DROP", "COMPATIBLE"):
                udp_ok = node_udp.get(leaf)
                if udp_ok is False:
                    issues.append(f"当前出口节点 {leaf} 不支持 UDP")
            notes.append(f"当前链路: {' -> '.join(chain)} (成员数={len(all_m)}, udp={node_udp.get(leaf)})")

        # 核对 /rules 中是否存在指向目标组的规则（inline 或 RULE-SET）
        if grp == "📱 Smart通话":
            hit_ip = any(r.get("payload") == f"{ip}/32" and r.get("proxy") == grp for r in rules_list)
            if not hit_ip:
                issues.append(f".1 /rules 中未找到 {ip}/32 -> {grp}")

        if issues:
            fails += len(issues)
            print(f"[FAIL] {name} ({ip} / {grp})")
            for e in issues:
                print(f"  - 问题: {e}")
        else:
            print(f"[OK]   {name} ({ip} / {grp})")
        for n in notes:
            print(f"  - 状态: {n}")

    print("\n=== 直连型 eSIM 网关 DNS & CNAME 链防假 IP 检查 ===")
    checked_targets: set[str] = set()
    for name, dom in DIRECT_EPDG:
        targets = [dom]
        for cn in dig_cnames(dom, "1.1.1.1"):
            if cn not in targets:
                targets.append(cn)
        for tdom in targets:
            if tdom in checked_targets:
                continue
            checked_targets.add(tdom)
            lan_a = dig(tdom, PROXY_HOST, "A")
            lan_aaaa = dig(tdom, PROXY_HOST, "AAAA")
            bad_fake = [x for x in lan_a if x.startswith("28.")]
            tag = name if tdom == dom else f"{name} -> CNAME"
            if bad_fake:
                fails += 1
                print(f"[FAIL] {tag} ({tdom}) 返回假 IP {bad_fake}（会误走代理！）")
            elif not lan_a or lan_aaaa:
                warns += 1
                print(f"[WARN] {tag} ({tdom}) -> A={lan_a} AAAA={lan_aaaa}")
            else:
                print(f"[OK]   {tag} ({tdom}) -> A={lan_a} (真实直连 IP, AAAA=空)")

    # 核对 Mihomo UDP 500/4500 兜底直连安全网（Mihomo /rules 序列化为 ((Network,udp) && (DstPort,500))）
    has_500 = any("dstport,500" in (r.get("payload") or "").lower() and r.get("proxy") == "DIRECT" for r in rules_list)
    has_4500 = any("dstport,4500" in (r.get("payload") or "").lower() and r.get("proxy") == "DIRECT" for r in rules_list)
    if has_500 and has_4500:
        print("[OK]   .1 Mihomo 存在 UDP 500/4500 兜底直连安全网规则")
    else:
        fails += 1
        print(f"[FAIL] .1 Mihomo 缺少 UDP 500/4500 兜底直连安全网规则 (500={has_500}, 4500={has_4500})")

    print("\n=== 老家 .0.254 策略组一致性检查 ===")
    try:
        lj_raw = subprocess.check_output(
            [
                "ssh", "-i", SSH_KEY, "-o", "ConnectTimeout=5", "root@192.168.0.254",
                "python3 -c \"import urllib.request,json,re; sec=re.search(r'^secret:\\s*[\\x27\\\"]?([^\\x27\\\"\\s#]+)',open('/etc/mihomo/config.yaml').read(),re.M).group(1); p=json.loads(urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:9090/proxies',headers={'Authorization':'Bearer '+sec}),timeout=5).read().decode())['proxies']; g=p.get('📱 Smart通话'); print(json.dumps({'exists':bool(g),'type':g.get('type') if g else '','all':g.get('all') if g else [],'now':g.get('now') if g else ''},ensure_ascii=False))\"",
            ],
            text=True,
        ).strip()
        lj = json.loads(lj_raw)
        if not lj["exists"] or not lj["all"] or lj["all"] == ["COMPATIBLE"]:
            fails += 1
            print(f"[FAIL] 老家 .0.254 📱 Smart通话 异常: {lj}")
        else:
            print(f"[OK]   老家 .0.254 📱 Smart通话: type={lj['type']} now={lj['now']} members={lj['all']}")
    except Exception as e:
        warns += 1
        print(f"[WARN] 老家 .0.254 检查失败: {e}")

    print(f"\n汇总: FAIL={fails}, WARN={warns}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
