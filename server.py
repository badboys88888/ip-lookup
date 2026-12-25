#!/usr/bin/env python3
# IP 反查域名 群晖后端: 静态页 + /api/search + /api/domains
# 谷歌搜索页是 JS 空壳抓不到结果, 实测后搜索走必应(cc=US)并标明来源;
# 绑定域名走 hackertarget 被动 DNS + 搜索文本提取, 逐个 dns.google A 记录验证。
import json, os, re, html, base64, urllib.request, urllib.parse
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

def verify_domain(domain, ip):
    try:
        req = urllib.request.Request(
            'https://dns.google/resolve?name=' + urllib.parse.quote(domain) + '&type=A',
            headers={'User-Agent': UA})
        with urllib.request.urlopen(req, timeout=8) as r:
            j = json.loads(r.read().decode())
        return any(a.get('type') == 1 and a.get('data') == ip for a in j.get('Answer') or [])
    except Exception:
        return False

def bound_domains(ip):
    candidates = {}  # domain -> source
    # 1) hackertarget 被动 DNS (免费额度)
    try:
        txt = fetch('https://api.hackertarget.com/reverseiplookup/?q=' + urllib.parse.quote(ip))
        for line in txt.splitlines():
            d = line.strip().lower()
            if re.match(r'^[a-z0-9.-]+\.[a-z]{2,}$', d):
                candidates[d] = 'hackertarget 被动 DNS'
    except Exception:
        pass
    # 2) 搜索结果文本提取
    s = search(ip)
    for r in s['results']:
        for text in (r['title'], r['url'], r['snippet']):
            for d in DOMAIN_RE.findall(text.lower()):
                candidates.setdefault(d, s['source'] + '搜索提取')
    verified, unverified = [], []
    for d, src in list(candidates.items())[:40]:
        if any(d == k or d.endswith('.' + k) for k in SKIP):
            continue
        if verify_domain(d, ip):
            verified.append({'domain': d, 'source': src})
        else:
            unverified.append(d)
    return {'ip': ip, 'verified': verified, 'unverified_count': len(unverified),
            'search_source': s['source'], 'results': s['results']}

class H(SimpleHTTPRequestHandler):
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        if u.path in ('/api/search', '/api/domains', '/api/google'):
            qs = urllib.parse.parse_qs(u.query)
            try:
                if u.path == '/api/domains':
                    data = bound_domains((qs.get('ip') or [''])[0])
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
