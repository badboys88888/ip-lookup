#!/usr/bin/env python3
# IP 反查域名 群晖后端: 静态页 + /api/search + /api/domains
# 谷歌搜索页是 JS 空壳抓不到结果, 实测后搜索走必应(cc=US)并标明来源;
# 绑定域名只来自被动 DNS 数据源(robtex/mnemonic/urlscan/hackertarget), 逐个 dns.google A 记录验证; 搜索结果只展示不提取候选(太脏)。
import json, os, re, html, base64, ipaddress, time, threading, urllib.request, urllib.parse, urllib.error
from concurrent.futures import ThreadPoolExecutor
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler

PROXY = 'http://192.168.6.2:7890'
UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36'
os.chdir(os.path.dirname(os.path.abspath(__file__)))

def fetch(url, timeout=15):
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({'http': PROXY, 'https': PROXY}))
    req = urllib.request.Request(url, headers={'User-Agent': UA, 'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.8'})
    with opener.open(req, timeout=timeout) as r:
        return r.read().decode('utf-8', 'ignore')

def strip_tags(s):
    return html.unescape(re.sub(r'<[^>]+>', ' ', s)).strip()

def google_search(q):
    # 实测: 返回 JS 空壳, 解析不到结果时返回 []
    try:
        h = fetch('https://www.google.com/search?q=' + urllib.parse.quote(q) + '&hl=zh-CN')
    except Exception:
        return []
    out = []
    for m in re.finditer(r'<a href="/url\?q=(https?[^&"]+)[^"]*"[^>]*>(.*?)</a>', h, re.S):
        title = strip_tags(m.group(2))
        if title:
            out.append({'title': title, 'url': urllib.parse.unquote(m.group(1)), 'snippet': ''})
    return out[:10]

def bing_search(q):
    h = fetch('https://www.bing.com/search?q=' + urllib.parse.quote(q) + '&cc=US&setlang=en')
    out = []
    for block in re.findall(r'<li class="b_algo".*?</li>', h, re.S):
        m = re.search(r'<h2[^>]*><a[^>]+href="([^"]+)"[^>]*>(.*?)</a>', block, re.S)
        if not m:
            continue
        sn = re.search(r'<p[^>]*>(.*?)</p>', block, re.S)
        url = html.unescape(m.group(1))
        um = re.search(r'[?&]u=a1([A-Za-z0-9_-]+)', url)
        if um:
            try:
                url = base64.urlsafe_b64decode(um.group(1) + '=' * (-len(um.group(1)) % 4)).decode()
            except Exception:
                pass
        out.append({'title': strip_tags(m.group(2)), 'url': url,
                    'snippet': strip_tags(sn.group(1)) if sn else ''})
    return out[:10]

def search(q):
    res = google_search(q)
    if res:
        return {'source': '谷歌', 'results': res}
    try:
        res = bing_search(q)
    except Exception as e:
        return {'source': '必应', 'results': [], 'error': str(e)}
    return {'source': '必应（谷歌抓不到结果，自动切换）', 'results': res}

DOMAIN_RE = re.compile(r'\b(?:[a-z0-9-]+\.)+(?:com|net|org|xyz|top|site|online|info|io|me|cc|tv|cz|sk|de|uk|cn|hk|tw|jp|kr|sg|us|eu|ru|su|ddns\.net|freeddns\.org|duckdns\.org|no-ip\.(?:com|org|biz)|dyndns\.org)\b', re.I)
SKIP = ('google.com', 'bing.com', 'microsoft.com', 'duckduckgo.com', 'wikipedia.org',
        'hackertarget.com', 'vodafone.cz')  # vodafone.cz 是运营商 PTR 域, 不算绑定

def resolve_a(domain):
    try:
        req = urllib.request.Request(
            'https://dns.google/resolve?name=' + urllib.parse.quote(domain) + '&type=A',
            headers={'User-Agent': UA})
        with urllib.request.urlopen(req, timeout=8) as r:
            j = json.loads(r.read().decode())
        return [a['data'] for a in j.get('Answer') or [] if a.get('type') == 1]
    except Exception:
        return []

def verify_domain(domain, ip):
    return ip in resolve_a(domain)

class Quota(Exception):
    pass

# ---- 本地缓存(省额度): cache.json, 按 源:IP 存候选列表, 3 天有效 ----
CACHE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'cache.json')
_cache_lock = threading.Lock()
try:
    _cache = json.load(open(CACHE_FILE))
except Exception:
    _cache = {}
def cache_get(key):
    with _cache_lock:
        e = _cache.get(key)
    if e and time.time() - e.get('ts', 0) < 3 * 86400:
        return e.get('v')
    return None
_cache_last_save = [0]
def cache_flush():
    with _cache_lock:
        _cache_last_save[0] = time.time()
        try:
            with open(CACHE_FILE + '.tmp', 'w') as f:
                json.dump(_cache, f)
            os.replace(CACHE_FILE + '.tmp', CACHE_FILE)
        except Exception:
            pass
def cache_put(key, v):
    with _cache_lock:
        _cache[key] = {'ts': time.time(), 'v': v}
    if time.time() - _cache_last_save[0] > 10:
        cache_flush()

def _dead(name, ttl):
    e = _cache.get(name + '_quota_dead') or {}
    return [bool(e.get('v')) and time.time() - e.get('ts', 0) < ttl]
_ht_quota_dead = _dead('ht', 86400)
_robtex_dead = _dead('robtex', 3600)      # robtex 免费 10 次/小时
_mnemonic_dead = _dead('mnemonic', 86400) # mnemonic 免费额度用完回 402
def hackertarget(ip):
    hit = cache_get('ht:' + ip)
    if hit is not None:
        return hit
    if _ht_quota_dead[0]:
        raise Quota('API count exceeded - Increase Quota with Membership')
    txt = fetch('https://api.hackertarget.com/reverseiplookup/?q=' + urllib.parse.quote(ip))
    low = txt.lower()
    if 'exceeded' in low or 'api count' in low or 'rate limit' in low:
        _ht_quota_dead[0] = True
        cache_put('ht_quota_dead', True)
        raise Quota(txt.strip()[:120])
    out = []
    for line in txt.splitlines():
        d = line.strip().lower()
        if re.match(r'^[a-z0-9.-]+\.[a-z]{2,}$', d):
            out.append(d)
    cache_put('ht:' + ip, out)
    return out

def _clean(domains):
    out = []
    for d in domains:
        d = (d or '').strip().lower().rstrip('.')
        if re.match(r'^[a-z0-9.-]+\.[a-z]{2,}$', d) and d not in out:
            out.append(d)
    return out

def robtex(ip):
    hit = cache_get('robtex:' + ip)
    if hit is not None:
        return hit
    if _robtex_dead[0]:
        raise Quota('robtex rate limit')
    j = json.loads(fetch('https://freeapi.robtex.com/ipquery/' + urllib.parse.quote(ip)))
    if j.get('status') == 'ratelimited':
        _robtex_dead[0] = True
        cache_put('robtex_quota_dead', True)
        raise Quota('robtex rate limit')
    out = _clean([(item.get('o') or '') for key in ('act', 'pas') for item in j.get(key) or []])
    cache_put('robtex:' + ip, out)
    return out

def mnemonic(ip):
    hit = cache_get('mnemonic:' + ip)
    if hit is not None:
        return hit
    if _mnemonic_dead[0]:
        raise Quota('mnemonic quota')
    try:
        j = json.loads(fetch('https://api.mnemonic.no/pdns/v3/' + urllib.parse.quote(ip) + '?limit=50'))
    except urllib.error.HTTPError as e:
        if e.code == 402:
            _mnemonic_dead[0] = True
            cache_put('mnemonic_quota_dead', True)
            raise Quota('mnemonic quota')
        raise
    out = _clean([(item.get('query') or '') for item in j.get('data') or []
                  if item.get('rrtype') in ('a', 'aaaa', None)])
    cache_put('mnemonic:' + ip, out)
    return out

def urlscan(ip):
    hit = cache_get('urlscan:' + ip)
    if hit is not None:
        return hit
    j = json.loads(fetch('https://urlscan.io/api/v1/search/?q=' +
                         urllib.parse.quote('ip:' + ip) + '&size=100'))
    doms = []
    for r in j.get('results') or []:
        page = r.get('page') or {}
        if page.get('ip') != ip:  # ip: 搜索会命中页面引用的其它 IP, 只留页面本身在这个 IP 的
            continue
        doms.append(page.get('domain') or '')
        doms.append((r.get('task') or {}).get('domain') or '')
    out = _clean(doms)
    cache_put('urlscan:' + ip, out)
    return out

SOURCES = [('robtex 被动 DNS', robtex), ('mnemonic 被动 DNS', mnemonic),
           ('urlscan.io', urlscan), ('hackertarget 被动 DNS', hackertarget)]

def passive_candidates(ip, include_urlscan=True):
    """返回 ({domain: source}, ht_error, ht_ok)。只用被动 DNS 数据源。"""
    candidates, ht_error, ht_ok, checked = {}, '', False, 0
    def run(name_fn):
        name, fn = name_fn
        try:
            return name, fn(ip), ''
        except Quota as e:
            return name, None, str(e)
        except Exception:
            return name, [], ''
    srcs = SOURCES if include_urlscan else [x for x in SOURCES if not x[0].startswith('urlscan')]
    with ThreadPoolExecutor(max_workers=4) as ex:
        for name, doms, err in ex.map(run, srcs):
            if doms is None:
                ht_error = err
                continue
            checked += 1
            if name.startswith('hackertarget'):
                ht_ok = True
            for d in doms:
                candidates.setdefault(d, name)
    return candidates, ht_error, ht_ok, checked

def bound_domains(ip):
    candidates, ht_error, _, _checked = passive_candidates(ip)
    if ht_error:
        ht_error = 'hackertarget 免费额度已用完（其它被动 DNS 源照常查）: ' + ht_error
    s = search(ip)  # 搜索结果只展示, 不提取候选
    ptr = ptr_lookup(ip)
    verified, unverified = [], []
    for d, src in list(candidates.items())[:40]:
        if d == ptr or any(d == k or d.endswith('.' + k) for k in SKIP):
            continue
        ips = resolve_a(d)
        if ip in ips:
            verified.append({'domain': d, 'source': src})
        else:
            unverified.append({'domain': d, 'source': src, 'resolves_to': ips})
    return {'ip': ip, 'verified': verified, 'unverified': unverified,
            'unverified_count': len(unverified), 'ht_error': ht_error,
            'search_source': s['source'], 'results': s['results']}

def ptr_lookup(ip):
    name = '.'.join(reversed(ip.split('.'))) + '.in-addr.arpa'
    try:
        req = urllib.request.Request(
            'https://dns.google/resolve?name=' + name + '&type=PTR',
            headers={'User-Agent': UA})
        with urllib.request.urlopen(req, timeout=8) as r:
            j = json.loads(r.read().decode())
        a = [x['data'].rstrip('.') for x in j.get('Answer') or [] if x.get('type') == 12]
        return a[0] if a else None
    except Exception:
        return None

def range_lookup(net_str):
    net_str = net_str.strip()
    if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}$', net_str):
        net_str += '.0/24'
    net = ipaddress.ip_network(net_str, strict=False)
    if net.num_addresses > 256:
        return {'error': '网段太大, 最多查 /24 (256 个), 你输入的是 /%d' % net.prefixlen, 'rows': []}
    ips = [str(x) for x in net]
    with ThreadPoolExecutor(max_workers=24) as ex:
        ptrs = list(ex.map(ptr_lookup, ips))
    rows = [{'ip': ip, 'ptr': p, 'verified': [], 'unverified': [], 'bound_checked': False}
            for ip, p in zip(ips, ptrs)]
    # 绑定域名: hackertarget 免费额度有限, 分批查, 超限即停并注明
    checked, quota_hit = 0, ''
    BATCH = 24
    for i in range(0, len(rows), BATCH):
        batch = rows[i:i+BATCH]
        def job(row):
            cand_map, ht_err, ht_ok, src_checked = passive_candidates(row['ip'], include_urlscan=False)  # 网段查跳过 urlscan(慢且只有30天), 单查才用
            row['_bound_checked'] = src_checked > 0
            row['_ht_ok'] = ht_ok
            v, u = [], []
            for d in cand_map:
                if d == row['ptr']:
                    continue
                if any(d == k or d.endswith('.' + k) for k in SKIP):
                    continue
                resolved = resolve_a(d)
                if row['ip'] in resolved:
                    v.append(d)
                else:
                    u.append({'domain': d, 'resolves_to': resolved})
            return row, (v, u), ht_err
        with ThreadPoolExecutor(max_workers=BATCH) as ex:
            results = list(ex.map(job, batch))
        for row, res, err in results:
            if err and not quota_hit:
                quota_hit = err
            row['verified'], row['unverified'] = res
            row['bound_checked'] = row.pop('_bound_checked', False)
            if row['bound_checked']:
                checked += 1
    cache_flush()
    ht_checked = sum(1 for r in rows if r.pop('_ht_ok', False))
    return {'network': str(net), 'total': len(rows), 'rows': rows,
            'bound_checked': checked, 'bound_unchecked': len(rows) - checked,
            'ht_checked': ht_checked, 'quota_error': quota_hit}

class H(SimpleHTTPRequestHandler):
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        if u.path in ('/api/search', '/api/domains', '/api/google', '/api/range'):
            qs = urllib.parse.parse_qs(u.query)
            try:
                if u.path == '/api/domains':
                    data = bound_domains((qs.get('ip') or [''])[0])
                elif u.path == '/api/range':
                    data = range_lookup((qs.get('net') or [''])[0])
                else:
                    data = search((qs.get('q') or [''])[0])
            except Exception as e:
                data = {'error': str(e), 'results': []}
            body = json.dumps(data, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        super().do_GET()

if __name__ == '__main__':
    ThreadingHTTPServer(('0.0.0.0', 8896), H).serve_forever()
