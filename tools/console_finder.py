#!/usr/bin/env python3
"""console_finder.py - find ARTEX consoles in YOUR network (shadow IT, taken-over host).

  python3 tools/console_finder.py 10.20.0.0/24
  python3 tools/console_finder.py 203.0.113.0/28 --i-own-these-addresses

Sends GET / and /favicon.ico, plus /api/health on a match. It never tries to log in.
"""
import argparse
import concurrent.futures as cf
import hashlib
import ipaddress
import json
import re
import ssl
import sys
import urllib.error
import urllib.request

FAVICON = '8b567c0244f2dbee787165aea9c4ddabaaafb0fdb3b29899ac898c60a589856b'
TITLE = re.compile(r'<title>[^<]*(?:ARTEX|AntiFox|Autonomous Penetration Testing Console|自主渗透测试控制台)', re.I)
PORTS = (8787, 80, 443, 8080, 8443)
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def get(url, timeout):
    try:
        with urllib.request.urlopen(url, timeout=timeout, context=CTX) as r:
            return r.status, r.headers, r.read(200000)
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read(200000)
    except Exception:
        return None


def probe(host, port, timeout=2.0):
    for scheme in (('https', 'http') if port in (443, 8443) else ('http', 'https')):
        base = f'{scheme}://{"[" + host + "]" if ":" in host else host}:{port}'
        r = get(base + '/', timeout)
        if not r:
            continue
        why = []
        if TITLE.search(r[2].decode('utf-8', 'replace')):
            why.append('title')
        if 'realm="ARTEX' in (r[1].get('WWW-Authenticate') or '') or r[1].get('X-Artex-Auth'):
            why.append('authentication header')
        fav = get(base + '/favicon.ico', timeout)
        if fav and hashlib.sha256(fav[2]).hexdigest() == FAVICON:
            why.append('favicon')
        if why:
            h = get(base + '/api/health', timeout)
            if h and h[0] == 200 and b'"ok":true' in h[2].replace(b' ', b''):
                why.append('/api/health')
            return dict(url=base, evidence=why)
        return None
    return None


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cidr', nargs='+')
    ap.add_argument('--ports', default=','.join(map(str, PORTS)))
    ap.add_argument('--workers', type=int, default=32)
    ap.add_argument('--i-own-these-addresses', action='store_true', help='required for public addresses')
    ap.add_argument('--json', action='store_true')
    a = ap.parse_args(argv)
    hosts = []
    for c in a.cidr:
        n = ipaddress.ip_network(c, strict=False)
        if n.num_addresses > 1024:
            ap.error(f'{c}: at most 1024 addresses per network; split the range')
        if n.is_global and not a.i_own_these_addresses:
            ap.error(f'{c} is public: confirm with --i-own-these-addresses')
        hosts += [str(h) for h in (n.hosts() if n.num_addresses > 2 else n)]
    ports = [int(p) for p in a.ports.split(',')]
    with cf.ThreadPoolExecutor(min(a.workers, 64)) as ex:
        res = [r for r in ex.map(lambda t: probe(*t), [(h, p) for h in hosts for p in ports]) if r]
    print(json.dumps(res, indent=2) if a.json else '\n'.join(f"{r['url']}  ({', '.join(r['evidence'])})" for r in res) or 'no console found')
    return 1 if res else 0


if __name__ == '__main__':
    sys.exit(main())
