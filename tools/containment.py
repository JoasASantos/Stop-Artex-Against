#!/usr/bin/env python3
"""containment.py - turn artex_hunt findings into containment that expires.

  python3 tools/artex_hunt.py access.log --json > hunt.json
  python3 tools/containment.py hunt.json --allow 198.51.100.0/24          # print only
  python3 tools/containment.py hunt.json --allow 198.51.100.0/24 --apply  # write ./containment/

Writes, for the SAME clients: an nginx geo file (route to the shadow), a HAProxy list,
an nftables set and a Cloudflare IP list. It reloads no service and calls no API.
Everything expires: ARTEX operators change IP within minutes (S-RM), and an IP blocked
forever only collects false positives.
"""
import argparse
import ipaddress
import json
import sys
import time
from pathlib import Path


def select(findings, level, allow, private):
    ok, skipped = {}, {}
    for f in findings:
        if f['level'] != 'critical' and not (level == 'high' and f['level'] == 'high'):
            continue
        try:
            ip = ipaddress.ip_address(f['client'])
        except ValueError:
            skipped[str(f['client'])[:60]] = 'not an IP'
            continue
        if any(ip in n for n in allow):
            skipped[str(ip)] = 'on the allowlist'
        elif not ip.is_global and not private:
            skipped[str(ip)] = 'internal/reserved IP (use --private); it may be your own proxy'
        else:
            ok[str(ip)] = ', '.join(f['signals'])
    return ok, skipped


def render(active):
    ips = sorted(active, key=lambda i: (ipaddress.ip_address(i).version, int(ipaddress.ip_address(i))))
    v4 = [i for i in ips if ':' not in i]
    v6 = [i for i in ips if ':' in i]
    left = lambda i: max(1, int(active[i]['until'] - time.time()))
    nft = ['table inet artex {', '  set v4 { type ipv4_addr; flags timeout;' + (' elements = { ' + ', '.join(f'{i} timeout {left(i)}s' for i in v4) + ' };' if v4 else '') + ' }',
           '  set v6 { type ipv6_addr; flags timeout;' + (' elements = { ' + ', '.join(f'{i} timeout {left(i)}s' for i in v6) + ' };' if v6 else '') + ' }',
           '  chain input { type filter hook input priority -10; policy accept;', '    ip saddr @v4 counter drop', '    ip6 saddr @v6 counter drop', '  }', '}']
    return {'nginx-artex-flagged.conf': ''.join(f'{i} 1;\n' for i in ips),
            'haproxy-artex.lst': ''.join(i + '\n' for i in ips),
            'nftables-artex.nft': '\n'.join(nft) + '\n',
            'cloudflare-list.json': json.dumps([{'ip': i, 'comment': 'artex_hunt'} for i in ips], indent=1) + '\n'}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('hunt', help='JSON from artex_hunt.py')
    ap.add_argument('--out', default='containment')
    ap.add_argument('--ttl', type=int, default=3600, help='seconds (default 1 h)')
    ap.add_argument('--level', choices=['critical', 'high'], default='critical')
    ap.add_argument('--allow', action='append', default=[], help='CIDR never contained: proxies, offices, partners, authorised testers')
    ap.add_argument('--private', action='store_true', help='accept internal IPs')
    ap.add_argument('--max-new', type=int, default=50, help='stop if one run wants to contain more than this')
    ap.add_argument('--apply', action='store_true', help='write the files; without it, only print')
    a = ap.parse_args(argv)
    allow = [ipaddress.ip_network(c, strict=False) for c in a.allow]
    new, skipped = select(json.loads(Path(a.hunt).read_text(encoding='utf-8'))['findings'], a.level, allow, a.private)
    out, now = Path(a.out), time.time()
    sp = out / 'state.json'
    state = json.loads(sp.read_text()) if sp.exists() else {}
    active = {i: v for i, v in state.items() if v['until'] > now and not any(ipaddress.ip_address(i) in n for n in allow)}
    added = [i for i in new if i not in active]
    if len(added) > a.max_new:
        print(f'STOPPED: {len(added)} new IPs exceed --max-new {a.max_new}. Review: it may be a bad rule or the wrong source IP in the log.', file=sys.stderr)
        return 3
    for i, why in new.items():
        active[i] = {'until': now + a.ttl, 'why': why}
    for i in added:
        print(f'+ {i}  {a.ttl}s  {new[i]}')
    for i in state:
        if i not in active:
            print(f'- {i}  expired or released')
    for i, why in skipped.items():
        print(f'  {i}  skipped: {why}')
    print(f'{len(active)} active')
    if not a.apply:
        print('dry run: nothing written (use --apply)')
        return 0
    out.mkdir(exist_ok=True)
    for n, c in {**render(active), 'state.json': json.dumps(active, indent=1) + '\n'}.items():
        t = out / (n + '.tmp')
        t.write_text(c, encoding='utf-8')
        t.replace(out / n)
    return 0


if __name__ == '__main__':
    sys.exit(main())
