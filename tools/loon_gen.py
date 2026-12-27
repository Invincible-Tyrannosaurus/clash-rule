#!/usr/bin/env python3
"""由家里的分流生成手机 Loon 配置（2026-11-11，「一份规则管两边」）。

来源（唯一真相）：
  - 规则顺序和规则集：本仓库 Mihomo.yaml
  - 策略组：VM101 /etc/mihomo/config.yaml 的 proxy-groups（经 ssh 读，或 --groups 指定导出的 yaml）
  - 私有部分（订阅链接、节点过滤、插件、MITM 证书、[General]）：--private 指定的 Loon 配置，**不进仓库**
脚本只重写 [Proxy Group] [Rule] [Remote Rule] 三段，其余段原样取自私有部分。

用法（在 .43）：
  python3 tools/loon_gen.py --private /opt/Workspace/Projects/Network/LoonGen/private.conf --out /opt/Workspace/Projects/Network/LoonGen/out/Loon.conf

翻译约定：
  - 组名去掉开头图标，「手动切换」写成「指定节点」（和面板一致）
  - smart / url-test 地区组 → Loon url-test + 对应节点过滤器；「只列某地区单个节点」的 select 组 → select + 过滤器
  - 家里的 RULE-SET → 同一来源的 Loon .list（blackmatrix 有 _Domain 的一并引用）
  - GEOSITE、非标端口、MATCH 在 Loon 没有对应，见 SKIP；手机兜底统一 FINAL,漏网之鱼
  - 手机专用的几条见 PHONE_EXTRA（微信 / 腾讯直连、TestFlight、Crypto）
"""
import argparse, re, subprocess, sys, urllib.request, os, datetime
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GH = 'https://raw.githubusercontent.com/'
BM = GH + 'blackmatrix7/ios_rule_script/master/rule/Loon/'
ME = GH + 'Invincible-Tyrannosaurus/clash-rule/main/'

# 家里规则集名 → Loon 名单（按顺序，可多个）
SPECIAL = {
    'ChinaMax': [BM + 'ChinaMax/ChinaMax_No_IPv6.list', BM + 'ChinaMax/ChinaMax_Domain.list'],   # 手机 ip-mode=v4-only
    'Apple': [BM + 'Apple/Apple.list', BM + 'Apple/Apple_Domain.list'],
    'GlobalMedia': [BM + 'GlobalMedia/GlobalMedia.list', BM + 'GlobalMedia/GlobalMedia_Domain.list'],
    'Proxy_Blackmatrix': [BM + 'Proxy/Proxy.list', BM + 'Proxy/Proxy_Domain.list'],
    'Direct_Blackmatrix': [BM + 'Direct/Direct.list'],
    'Custom_Proxy_Classical': [GH + 'Aethersailor/Custom_OpenClash_Rules/main/rule/Custom_Proxy.list'],
    'Steam_CDN_Classical': [GH + 'Aethersailor/Custom_OpenClash_Rules/main/rule/Steam_CDN.list'],
    'Encrypted_DNS_Classical': [GH + 'Aethersailor/Custom_OpenClash_Rules/main/rule/Encrypted_DNS.list'],
    'SpeedTest_LM': [GH + 'LM-Firefly/Rules/master/SpeedTest.list'],
    'PROXY_LM': [GH + 'LM-Firefly/Rules/master/PROXY.list'],
    'DMCA_Sensitive': [GH + 'LM-Firefly/Rules/master/Special/DMCA-Sensitive.list'],
    'ProxyGFWlist': [GH + 'ACL4SSR/ACL4SSR/master/Clash/ProxyGFWlist.list'],
    # 11-19 家里把 Proxy_Blackmatrix / PROXY_LM / ProxyGFWlist 合成 MetaCubeX geolocation-!cn（mrs 二进制，Loon 用不了）；
    # 12-14 手机安全瘦身：去掉重复冗余的 PROXY_LM，保留 Proxy_Blackmatrix + ProxyGFWlist
    'GeoNonCN': [BM + 'Proxy/Proxy.list', BM + 'Proxy/Proxy_Domain.list',
                 GH + 'ACL4SSR/ACL4SSR/master/Clash/ProxyGFWlist.list'],
}
# 一个家里规则集对应多份手机名单时各自的标签（Loon 标签要唯一）
TAGS = {'GeoNonCN': ['Proxy_Blackmatrix', 'Proxy_Blackmatrix-域名', 'ProxyGFWlist']}
SKIP = {   # 家里有、手机不引用的规则集，及原因
    'PT_IP': '只有纯 IP 段没有 Loon 格式；手机不跑 PT，PT 域名名单照样直连',
    'Custom_Port_Direct': '作者只出 Clash 格式；手机不做「非标端口直连」，兜底统一走漏网之鱼',
    'Encrypted_DNS_Classical': '会拦掉手机 Loon 自己用的 alidns.com / doh.pub / 223.5.5.5；手机 DNS 由 Loon 统一处理，App 自带 HTTPDNS 由插件屏蔽',
    'SpeedTest_LM': '12-14 手机瘦身去掉冗余测速名单；测速走节点选择或手动切',
    'Local_Media': '家里本地私有媒体规则集，手机端保留在 private.conf 私有规则段，不进公网仓库',
}
GEOSITE_NOTE = {   # 家里的 GEOSITE 规则在手机上由谁兜住
    'category-public-tracker': 'PT / PrivateTracker 名单', 'category-pt': 'PT / PrivateTracker 名单',
    'google-cn': 'ChinaMax', 'category-games@cn': 'ChinaMax', 'category-game-platforms-download': 'Steam_CDN / Download',
    'private': 'Lan 名单', 'category-ai-!cn': 'AI 各名单', 'cn': 'ChinaMax',
}
PHONE_EXTRA = {   # (插在家里哪个规则集后面 / 前面, Loon 名单, 策略, 标签)
    'top_local': [],   # 11-11 起本地规则都并进了仓库名单（linkcube 在 Direct 里）
    'after': {
        'Direct_Invincible': [(BM + 'WeChat/WeChat.list', '全球直连', '手机-微信'), (BM + 'Tencent/Tencent.list', '全球直连', '手机-腾讯'),
                              (BM + 'Tencent/Tencent_Domain.list', '全球直连', '手机-腾讯-域名')],
        'Proxy_Invincible': [(ME + 'Crypto.list', '节点选择', '手机-Crypto')],
        # 11-19 家里去掉了 ChinaMax（国内域名在 MosDNS 步就直连）；12-14 手机瘦身：保留 ChinaMax_Domain 域名库防误伤国内 App，去掉冗余 ChinaMax_No_IPv6（IP 有末尾 GEOIP,cn 兜底）
        'GeoNonCN': [(BM + 'ChinaMax/ChinaMax_Domain.list', '全球直连', 'ChinaMax-域名')],
    },
    'before': {'Apple': [(BM + 'TestFlight/TestFlight.list', '节点选择', '手机-TestFlight')]},
}
REGION_FILTER = {'hk': 'HK香港节点', 'tw': 'TW台湾节点', 'us': 'US美国节点', 'jp': 'JP日本节点', 'kr': 'KR韩国节点', 'sg': 'SG狮城节点', 'uk': 'UK英国节点', 'th': 'TH泰国节点'}
WD_REGION_FILTER = {'hk': 'WD香港节点', 'tw': 'WD台湾节点', 'us': 'WD美国节点', 'jp': 'WD日本节点', 'kr': 'WD韩国节点', 'sg': 'WD狮城节点'}
REGION_KEYS = {'hk': ['香港', 'HK', 'Hong'], 'tw': ['台湾', 'TW', 'Taiwan'], 'us': ['美国', 'USA', 'United States'],
               'jp': ['日本', 'JP', 'Japan'], 'kr': ['韩国', 'KR', 'Korea'], 'sg': ['狮城', '新加坡', 'SG', 'Singapore'],
               'uk': ['英国', 'GBR', 'United Kingdom'], 'th': ['泰国', 'Thailand']}   # 12-14「🏡 英卡住宅」组；Line 组的筛选是泰国
ICON_FALLBACK = {   # 家里图标不在 Koolson/Qure 时用的公开图标
    'AI服务': GH + 'Koolson/Qure/master/IconSet/Color/Bot.png',
    '谷歌服务': GH + 'Koolson/Qure/master/IconSet/Color/Google_Search.png',
    'Adobe': GH + 'lige47/QuanX-icon-rule/main/icon/04ProxySoft/Adobe.png',
    '回家网络': GH + 'Koolson/Qure/master/IconSet/Color/Domestic.png',
    'Talkatone': GH + 'luestr/IconResource/main/App_icon/120px/Talkatone.png',
    '甲骨文云': GH + 'Koolson/Qure/master/IconSet/Color/Server.png',
    '小米服务': GH + 'luestr/IconResource/main/App_icon/120px/MiHome.png',
    '亚马逊': GH + 'Koolson/Qure/master/IconSet/Color/Prime_Video.png',
}
ALIAS = {'手动切换': '指定节点'}
HOME_ONLY_PROVIDERS = {'vpngate', 'free-front', 'ur-resi', 'home-pool'}
# 家里按 AI 工具分的组（11-18 起）：手机 / Mac 上仍合成一个「AI服务」，规则指向它，不单独生成组；日韩家宽在手机映射到「日本节点」与家里纯日本家宽对齐
PHONE_MERGE = {'ChatGPT': 'AI服务', 'Claude': 'AI服务', 'Gemini': 'AI服务', 'Grok': 'AI服务', '检测': 'AI服务', '日韩家宽': '日本节点', 'Smart通话': '保号卡'}   # 检测：11-21 家里新组，手机跟 AI；Smart通话：iOS 16.4+ 本机 VPN 绕过 VoWiFi，手机归并保号卡不单建组
# 12-14：手机上把 AT&T 纯净住宅（US住宅节点）排在 AI / 美卡住宅 / Paypal / Talkatone 首位（保持 select 手动固定不乱跳 IP），且 AI服务保留切台/日/新
PHONE_GROUP_FILTERS = {
    'AppleAI-UDP': ['AppleAI节点', 'US住宅节点', 'JP日本节点'],
    'AI服务': ['US住宅节点', 'US美国节点', 'TW台湾节点', 'JP日本节点', 'SG狮城节点'],
    '美卡住宅': ['US住宅节点', 'US美国节点'],
    '英卡住宅': ['UK住宅节点', 'UK英国节点', 'US住宅节点'],
    'Paypal': ['US住宅节点', 'US美国节点'],
    'Talkatone': ['US住宅节点', 'US美国节点'],
}
HOME_ONLY_GROUP_NAMES = {'家宽前置', '美卡前置', '免费双前置', 'UR住宅', '商业日韩家宽', 'Maya菲律宾家宽', 'Maya菲律宾备选', 'Smart通话', '纯净家宽优先', '日本家宽自动', '韩国家宽自动', 'AppleAI-UDP高速', '节点体检', 'MESL中转前置', 'MESL前置-LC', 'MESL前置-WD'}
PRIVATE_RULES_START = '# >>> PRIVATE-RULES-START'
PRIVATE_RULES_END = '# <<< PRIVATE-RULES-END'
# 私有部分（旧手机配置）插件里的旧组名 → 新组名
OLDMAP = {'Bilibili': '哔哩哔哩', 'YouTube': '油管', 'Netflix': '奈飞', 'Tencent': '全球直连', 'ChatGPT': 'AI服务', 'PayPal': 'Paypal', 'Speed Test': 'Speedtest', '手动选择': '指定节点'}


def clean(name):
    """去掉组名开头的图标；手动切换 → 指定节点。"""
    if name in ('DIRECT', 'REJECT'):
        return name
    parts = name.split(' ', 1)
    s = parts[1] if len(parts) == 2 and not re.search(r'[A-Za-z0-9一-鿿]', parts[0]) else name
    return ALIAS.get(s, s)


def region_of(text):
    for code, keys in REGION_KEYS.items():
        if any(k in text for k in keys):
            return code
    return None


def http_ok(url, cache={}):
    if url not in cache:
        try:
            r = urllib.request.urlopen(urllib.request.Request(url, method='HEAD', headers={'User-Agent': 'curl/8'}), timeout=15)
            cache[url] = r.status == 200
        except Exception:
            cache[url] = False
    return cache[url]


def loon_lists(name, url):
    if name in SPECIAL:
        return SPECIAL[name]
    if 'Invincible-Tyrannosaurus/clash-rule' in url:
        return [ME + url.rsplit('/', 1)[1].replace('.yaml', '.list')]
    m = re.search(r'blackmatrix7/ios_rule_script/.*?/rule/Clash/([^/]+)/', url)
    if m:
        n = m.group(1); out = [BM + f'{n}/{n}.list']
        if http_ok(BM + f'{n}/{n}_Domain.list'):
            out.append(BM + f'{n}/{n}_Domain.list')
        return out
    raise SystemExit(f'规则集 {name} 不知道 Loon 版在哪：{url}（加进 SPECIAL 或 SKIP）')


def icon(g, name):
    u = str(g.get('icon') or '')
    m = re.search(r'/iconlib/qure/(?:[0-9a-f]{6}-)?(.+\.png)$', u)
    if m:
        c = GH + 'Koolson/Qure/master/IconSet/Color/' + m.group(1)
        if http_ok(c):
            return c
    if name in ICON_FALLBACK:
        return ICON_FALLBACK[name]
    code = region_of(g['name'])
    if g.get('type') in ('smart', 'url-test') and code:
        return GH + f'Orz-3/mini/master/Color/{code.upper()}.png'
    return ''


def members(g):
    """组成员名：去图标；手机上合并掉的组（Gemini 等）换成合并后的组，去重保序（11-21：谷歌服务默认跟 Gemini）。"""
    out = []
    for x in g.get('proxies') or []:
        n = clean(x); n = PHONE_MERGE.get(n, n)
        if n not in out:
            out.append(n)
    return out


def groups_to_loon(groups, filters, manual_proxies=()):
    out = []
    if 'Tailscale' in manual_proxies:
        ic_home = ICON_FALLBACK.get('回家网络', '')
        tail_home = f',img-url = {ic_home}' if ic_home else ''
        out.append(f'回家网络 = select,Tailscale,DIRECT{tail_home}')
    for g in groups:
        name = clean(g['name']); t = g['type']; ic = icon(g, name)
        if name in PHONE_MERGE:
            continue
        tail = f',img-url = {ic}' if ic else ''
        if name in PHONE_GROUP_FILTERS:
            fs = PHONE_GROUP_FILTERS[name]
            for f in fs:
                if f not in filters:
                    raise SystemExit(f'私有部分 [Remote Filter] 里没有 {f}')
            out.append(f'{name} = select,' + ','.join(fs) + tail)
        elif name.startswith('WD') and region_of(name) in WD_REGION_FILTER:
            # 12-24 拍平视频流媒体 WD 优先回落组：直接引用 [Remote Filter]（WD在前、LinkCube主力在后），避免 Loon fallback 嵌套 url-test
            code = region_of(name)
            wf, lf = WD_REGION_FILTER[code], REGION_FILTER[code]
            for f in (wf, lf):
                if f not in filters:
                    raise SystemExit(f'私有部分 [Remote Filter] 里没有 {f}')
            ic_wd = ic or GH + f'Orz-3/mini/master/Color/{code.upper()}.png'
            tail_wd = f',img-url = {ic_wd}' if ic_wd else ''
            out.append(f'{name} = fallback,{wf},{lf},url = https://www.gstatic.com/generate_204,interval = 600,max-timeout = 5000{tail_wd}')
        elif name == 'Maya专线':
            fs = ('PH菲律宾家宽', 'PH菲律宾节点', 'JP家宽节点')
            for f in fs:
                if f not in filters:
                    raise SystemExit(f'私有部分 [Remote Filter] 里没有 {f}')
            out.append(f'{name} = fallback,{",".join(fs)},url = https://www.gstatic.com/generate_204,interval = 300,max-timeout = 3000,hidden = true')
        elif g.get('use'):
            code = region_of(g['name']) if t in ('smart', 'url-test', 'fallback', 'load-balance') else region_of(str(g.get('filter', '')))
            uses = set(g.get('use') or [])
            if name == '指定节点':
                f = '所有节点'
            elif name == '冷门地区':
                f = 'LM冷门地区'
            elif (uses == {'sub-s2'} or name.endswith('备用')) and code in WD_REGION_FILTER:
                f = WD_REGION_FILTER[code]
            elif code:
                f = REGION_FILTER[code]
            else:
                raise SystemExit(f'组 {g["name"]} 认不出用哪个节点过滤器')
            if f not in filters:
                raise SystemExit(f'私有部分 [Remote Filter] 里没有 {f}')
            if t in ('smart', 'url-test', 'fallback', 'load-balance'):
                iv = 900 if (uses == {'sub-s2'} or name.endswith('备用')) else 600
                out.append(f'{name} = url-test,{f},url = https://www.gstatic.com/generate_204,interval = {iv},tolerance = 50{tail}')
            else:
                # 混合组（如 Line 同时有 proxies 地区组和 use 地区筛选）保留原有 proxies，避免订阅无该地区节点时变 0 节点空组
                mems = members(g)
                items = mems + ([f] if f not in mems else [])
                out.append(f'{name} = select,' + ','.join(items) + tail)
        else:
            out.append(f'{name} = select,' + ','.join(members(g)) + tail)
    return out


def rules_to_loon(rules, providers, home_groups):
    local, remote, notes = list(PHONE_EXTRA['top_local']), [], []
    for r in rules:
        p = [x.strip() for x in r.split(',')]; t = p[0]
        if t == 'RULE-SET':
            name, pol = p[1], clean(p[2]); pol = PHONE_MERGE.get(pol, pol)
            if name in SKIP:
                notes.append(f'跳过 {name}：{SKIP[name]}'); continue
            for u, ppol, tag in PHONE_EXTRA['before'].get(name, []):
                remote.append((u, ppol, tag))
            lists = loon_lists(name, providers[name]['url'])
            for i, u in enumerate(lists):
                remote.append((u, pol, TAGS[name][i] if name in TAGS else name + ('' if i == 0 else '-域名')))
            for u, ppol, tag in PHONE_EXTRA['after'].get(name, []):
                remote.append((u, ppol, tag))
        elif t == 'GEOSITE':
            notes.append(f'GEOSITE,{p[1]} 手机上由 {GEOSITE_NOTE.get(p[1], "后面的名单")} 兜住')
        elif t == 'GEOIP' and p[1].lower() == 'private':
            notes.append('GEOIP,private 手机上由 Lan 名单和 skip-proxy 兜住（Loon 的 GeoIP 库没有 private）')
        elif t in ('IP-CIDR', 'IP-CIDR6', 'GEOIP', 'IP-ASN'):
            local.append(f'{t},{p[1]},{PHONE_MERGE.get(clean(p[2]), clean(p[2]))},no-resolve')
        elif t in ('DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD'):
            local.append(f'{t},{p[1]},{PHONE_MERGE.get(clean(p[2]), clean(p[2]))}')
        elif t in ('DST-PORT', 'MATCH'):
            notes.append(f'{r} → 手机统一 FINAL,漏网之鱼')
        elif t in ('AND', 'OR', 'NOT'):
            notes.append(f'跳过复合规则 {r}（手机端由 Loon 自行管理 QUIC/策略）')
        else:
            raise SystemExit(f'不认识的规则：{r}')
    local.append('FINAL,漏网之鱼')
    return local, remote, notes


def extract_private_rules(rule_lines):
    """提取私有配置 [Rule] 中的保护块（PRIVATE-RULES-START..END），重新生成时永久保留在最前面。"""
    out, inside = [], False
    for l in rule_lines:
        s = l.strip()
        if s == PRIVATE_RULES_START:
            inside = True
            out.append(l)
            continue
        if s == PRIVATE_RULES_END:
            if inside:
                out.append(l)
            inside = False
            continue
        if inside:
            out.append(l)
    return out


def bundle_remote_rules(remote):
    """仅合并相邻且策略完全一致的远程规则，100% 保持匹配顺序不变，大幅减少手机端并发拉取次数。"""
    bundles = []
    for url, pol, tag in remote:
        if bundles and bundles[-1]['policy'] == pol:
            bundles[-1]['sources'].append({'tag': tag, 'url': url})
        else:
            bundles.append({'policy': pol, 'sources': [{'tag': tag, 'url': url}]})
    pol_cnt = {}
    out = []
    for idx, b in enumerate(bundles, 1):
        pol = b['policy']
        pol_cnt[pol] = pol_cnt.get(pol, 0) + 1
        slug = f'r{idx:02d}'
        # 标签可读且全局唯一
        if len(b['sources']) == 1:
            btag = b['sources'][0]['tag']
        else:
            btag = f'聚合-{pol}' + (f'-{pol_cnt[pol]}' if pol_cnt[pol] > 1 else '')
        out.append({'slug': slug, 'policy': pol, 'tag': btag, 'sources': b['sources']})
    # 去重防同名 tag
    seen = {}
    for b in out:
        t = b['tag']
        if t in seen:
            seen[t] += 1
            b['tag'] = f'{t}-{seen[t]}'
        else:
            seen[t] = 1
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--private', required=True); ap.add_argument('--out', required=True)
    ap.add_argument('--groups', help='导出的 mihomo 配置（默认经 ssh 读 VM101）')
    ap.add_argument('--local-rules-base', help='启用本地聚合规则 URL 前缀（如 http://192.168.3.1:8080/api/loon/rule）')
    ap.add_argument('--rules-manifest', help='输出本地聚合规则清单 JSON 路径')
    a = ap.parse_args()
    home = yaml.safe_load(open(os.path.join(ROOT, 'Mihomo.yaml'), encoding='utf-8'))
    if a.groups:
        cfg = yaml.safe_load(open(a.groups, encoding='utf-8'))
    else:
        key = os.path.expanduser('~/.ssh/id_pve')
        if not os.path.exists(key):
            key = '/root/.ssh/id_pve'
        txt = subprocess.run(['ssh', '-i', key, '-o', 'BatchMode=yes', 'root@192.168.3.1',
                              "python3 -c \"import yaml,sys; y=yaml.safe_load(open('/etc/mihomo/config.yaml')); yaml.safe_dump({'proxy-groups': y['proxy-groups']}, sys.stdout, allow_unicode=True)\""],
                             capture_output=True, text=True, check=True).stdout
        cfg = yaml.safe_load(txt)
    # 12-24：hidden 只管前端隐藏，不能在符号表阶段直接丢弃（否则 香港备用 / WD香港 等引用会悬空）；
    # 只剔除家里专有节点源（vpngate/free-front/ur-resi/home-pool）与家里固定分流口，其余组由后续可达性剪枝决定去留
    all_groups = cfg['proxy-groups']
    home_only = {g['name'] for g in all_groups if (g.get('use') and set(g['use']) <= HOME_ONLY_PROVIDERS) or clean(g['name']) in HOME_ONLY_GROUP_NAMES or clean(g['name']).startswith('分流口-')}
    groups = [dict(g, proxies=[x for x in g.get('proxies') or [] if x not in home_only]) for g in all_groups if g['name'] not in home_only]
    priv = open(a.private, encoding='utf-8').read().split('\n')
    sections, sec = {}, None; order = []
    for l in priv:
        if l.startswith('['):
            sec = l.strip(); sections[sec] = []; order.append(sec); continue
        if sec:
            sections[sec].append(l)
    filters = {l.split('=')[0].strip() for l in sections.get('[Remote Filter]', []) if '=' in l and not l.strip().startswith('#')}
    manual_proxies = {l.split('=')[0].strip() for l in sections.get('[Proxy]', []) if '=' in l and not l.strip().startswith('#')}
    priv_rules = extract_private_rules(sections.get('[Rule]', []))
    g_lines = groups_to_loon(groups, filters, manual_proxies)
    local, remote, notes = rules_to_loon(home['rules'], home['rule-providers'], groups)
    # 手机上没有任何规则 / 组 / 插件用到的组不生成（如「非标端口」：手机不做端口分流）
    plug = '\n'.join(sections.get('[Plugin]', []))
    all_local_rules = [l for l in (priv_rules + local) if l.strip() and not l.strip().startswith('#')]
    while True:
        refs = {pol for _, pol, _ in remote} | {l.rsplit(',', 2)[-2] if l.endswith('no-resolve') else l.rsplit(',', 1)[-1] for l in all_local_rules}
        for gl in g_lines:
            refs |= set(gl.split('=', 1)[1].split(',img-url')[0].split(',')[1:])
        refs |= {'节点选择', '漏网之鱼'} | {OLDMAP.get(x.strip(), x.strip()) for x in re.findall(r'policy=([^,\n]+)', plug)}
        drop = [gl for gl in g_lines if gl.split(' = ')[0] not in refs]
        if not drop:
            break
        for gl in drop:
            notes.append(f'手机上没人用，不生成组：{gl.split(" = ")[0]}')
        g_lines = [gl for gl in g_lines if gl not in drop]
    names = {gl.split(' = ')[0] for gl in g_lines} | manual_proxies | {'DIRECT', 'REJECT'}
    valid_members = names | filters | {l.split('=')[0].strip() for l in sections.get('[Remote Proxy]', []) if '=' in l and not l.strip().startswith('#')}
    for gl in g_lines:
        gname, rhs = gl.split(' = ', 1)
        head = rhs.split(',img-url')[0].split(',url =')[0].split(',interval =')[0]
        parts = [x.strip() for x in head.split(',')]
        gtype, gmems = parts[0], [x for x in parts[1:] if '=' not in x]
        assert gmems, f'策略组 {gname} 成员为空'
        for m in gmems:
            assert m in valid_members, f'策略组 {gname} 引用了不存在的成员：{m}'
        if gtype in ('fallback', 'url-test'):
            grp_set = {x.split(' = ')[0] for x in g_lines}
            for m in gmems:
                assert m not in grp_set, f'自动策略组 {gname}({gtype}) 不允许嵌套子策略组：{m}'
    for _, pol, tag in remote:
        assert pol in names, f'{tag} 的策略 {pol} 不存在'
    for rl in all_local_rules:
        pol = rl.rsplit(',', 2)[-2] if rl.endswith('no-resolve') else rl.rsplit(',', 1)[-1]
        assert pol in names, f'本地规则 {rl} 的策略 {pol} 不存在'
    stamp = datetime.datetime.now().strftime('%Y-%m-%d %H:%M')
    if a.local_rules_base:
        import json
        base = a.local_rules_base.rstrip('/')
        bundles = bundle_remote_rules(remote)
        if a.rules_manifest:
            os.makedirs(os.path.dirname(os.path.abspath(a.rules_manifest)), exist_ok=True)
            with open(a.rules_manifest, 'w', encoding='utf-8') as mf:
                json.dump({'generated_at': stamp, 'bundles': bundles}, mf, ensure_ascii=False, indent=2)
        remote_lines = [f'# 由 loon_gen.py 生成（{stamp}）：相邻同策略聚合为 {len(bundles)} 个本地规则包（原 {len(remote)} 条，顺序 100% 不变），由 .1 局域网/Tailscale 毫秒级下发'] + [
            f"{base}/{b['slug']}?token=__LOON_TOKEN__, policy={b['policy']}, tag={b['tag']}, enabled=true"
            for b in bundles
        ] + ['']
        remote_count_desc = f'{len(bundles)} 个本地聚合包（原 {len(remote)} 条）'
    else:
        remote_lines = [f'# 由 loon_gen.py 生成（{stamp}）：顺序与家里 Mihomo.yaml 一致；「手机-」开头的是手机专用'] + [
            f'{u}, policy={pol}, tag={tag}, enabled=true' for u, pol, tag in remote
        ] + ['']
        remote_count_desc = f'{len(remote)}'
    gen = {
        '[Proxy Group]': [f'# 由 clash-rule tools/loon_gen.py 按家里 VM101 策略组生成（{stamp}），不要在手机上改组结构，改家里再重新生成'] + g_lines + [''],
        '[Rule]': priv_rules + ([f'# 由 loon_gen.py 生成（{stamp}）：家里 Mihomo.yaml 的行内规则 + 手机专用；IP 规则一律 no-resolve'] + local + ['']),
        '[Remote Rule]': remote_lines,
    }
    out = []
    for s in order:
        out.append(s)
        out += gen.get(s, sections[s])
    # 插件里指向旧组名的 policy 换成新组名
    txt = '\n'.join(out)
    txt = re.sub(r'policy=([^,\n]+)', lambda m: 'policy=' + OLDMAP.get(m.group(1).strip(), m.group(1).strip()), txt)
    for m in re.finditer(r'policy=([^,\n]+)', txt):
        assert m.group(1).strip() in names, f'插件 / 规则策略 {m.group(1)} 不存在'
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(txt)
    print(f'策略组 {len(g_lines)}，本地规则 {len(local)}，远程规则 {remote_count_desc} → {a.out}')
    for n in notes:
        print('  说明：' + n)


if __name__ == '__main__':
    main()
