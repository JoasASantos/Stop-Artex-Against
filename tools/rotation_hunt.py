#!/usr/bin/env python3
"""rotation_hunt.py - finds one attacker behind many IPs, and fast-flux domains.

  python3 tools/rotation_hunt.py web access.jsonl
  python3 tools/rotation_hunt.py dns dns.log        # Zeek JSON, Suricata EVE or {ts,query,answers,TTLs}

web  joins addresses that share a session, or a TLS fingerprint together with errors, and
     relays where a blocked address goes quiet and a new one carries on. Needs `session`
     (a short prefix or hash, never the full cookie) and/or `ja4` in the log.
dns  scores names whose answers keep changing across unrelated networks with a short TTL.
     A CDN can look alike: add yours with --allow.
"""
import argparse
import ipaddress
import json
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from artex_hunt import first, parse_line, parse_ts  # noqa: E402


def net(ip, v4=24, v6=48):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    return str(ipaddress.ip_network((a, v4 if a.version == 4 else v6), strict=False))


def widest(ev, key, window):
    """Largest set of distinct key(e) inside any time window."""
    best, cnt, lo = 0, Counter(), 0
    for e in ev:
        cnt[key(e)] += 1
        while e['ts'] - ev[lo]['ts'] > window:
            k = key(ev[lo])
            cnt[k] -= 1
            if not cnt[k]:
                del cnt[k]
            lo += 1
        best = max(best, len(cnt))
    return best


def web(lines, min_ips=4, window=3600, relay_gap=600):
    evs = []
    for ln in lines:
        e = parse_line(ln)
        if e:
            e['session'] = ''
            if ln.lstrip().startswith('{'):
                try:
                    e['session'] = str(first(json.loads(ln), 'session', 'session_tag'))
                except ValueError:
                    pass
            evs.append(e)
    evs.sort(key=lambda e: e['ts'])
    by_ip = defaultdict(list)
    for e in evs:
        by_ip[e['ip']].append(e)
    parent = {ip: ip for ip in by_ip}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    why = defaultdict(set)

    def join(ips, reason):
        ips = list(ips)
        for i in ips:
            why[i].add(reason)
            parent[find(i)] = find(ips[0])
    for field, label in (('session', 'one session on many networks'), ('ja4', 'one TLS fingerprint, many networks, mostly errors')):
        groups = defaultdict(list)
        for e in evs:
            if e[field]:
                groups[e[field]].append(e)
        for g in groups.values():
            if field == 'ja4':  # browsers share fingerprints: keep only addresses that mostly get errors
                bad = {ip for ip, l in by_ip.items() if len(l) >= 5 and sum(x['status'] >= 400 for x in l) / len(l) >= .5}
                g = [e for e in g if e['ip'] in bad]
            if g and widest(g, lambda e: net(e['ip']), window) >= (min_ips if field == 'ja4' else 3) and len({e['ip'] for e in g}) >= min_ips:
                join({e['ip'] for e in g}, label)
    # relay: A is blocked and stops; soon after, a never-seen B with the same session, TLS or User-Agent starts
    starts = sorted((l[0]['ts'], ip) for ip, l in by_ip.items())
    relays = Counter()
    for a, l in by_ip.items():
        if l[-1]['status'] not in (403, 429):
            continue
        for t, b in starts:
            if 0 < t - l[-1]['ts'] <= relay_gap and find(a) == find(b) and a != b:
                relays[find(a)] += 1
                break
    out, seen = [], defaultdict(list)
    for ip in by_ip:
        if why[ip]:
            seen[find(ip)].append(ip)
    for root, ips in seen.items():
        ev = sorted((e for i in ips for e in by_ip[i]), key=lambda e: e['ts'])
        sig = sorted(set().union(*(why[i] for i in ips)))
        if relays[root] >= 2:
            sig.append(f'{relays[root]} relays: blocked address stops, new one continues')
        err = sum(e['status'] >= 400 for e in ev) / len(ev)
        uas = {e['ua'] for e in ev}
        if len(uas) >= 3:
            sig.append(f'{len(uas)} different User-Agents')
        level = 'high' if len(sig) >= 3 else 'medium' if len(sig) == 2 or err > .5 else 'low'
        out.append(dict(level=level, addresses=len(ips), networks=len({net(i) for i in ips}), requests=len(ev), errors=round(err, 2),
                        minutes=round((ev[-1]['ts'] - ev[0]['ts']) / 60, 1), signals=sig, ips=sorted(ips)))
    return sorted(out, key=lambda c: -c['addresses'])


def parse_dns(ln):
    try:
        d = json.loads(ln)
    except ValueError:
        return []
    if not isinstance(d, dict):
        return []
    ts = parse_ts(first(d, 'ts', 'timestamp', 'time'))
    s = d.get('dns') if isinstance(d.get('dns'), dict) else None
    if s:  # Suricata EVE
        rows = [(a.get('rrname') or s.get('rrname'), a.get('rdata'), a.get('ttl')) for a in s.get('answers') or [] if isinstance(a, dict)]
    else:  # Zeek or generic
        ans, ttl = d.get('answers') or [], d.get('TTLs') or d.get('ttls') or []
        rows = [(d.get('query'), x, ttl[i] if i < len(ttl) else None) for i, x in enumerate(ans)]
    out = []
    for q, ip, t in rows:
        try:
            a = ipaddress.ip_address(str(ip))
        except ValueError:
            continue
        if q and ts is not None:
            out.append((ts, str(q).lower().rstrip('.'), str(a), t))
    return out


def dns(lines, allow=(), min_ips=10, min_nets=5, max_ttl=300):
    by = defaultdict(list)
    for ln in lines:
        for ts, q, ip, ttl in parse_dns(ln):
            if not any(q == x or q.endswith('.' + x) for x in allow):
                by[q].append((ts, ip, ttl))
    out = []
    for q, l in by.items():
        l.sort()
        ips = list(dict.fromkeys(i for _, i, _ in l))
        nets = {net(i, 16, 32) for i in ips}
        ttls = [float(t) for _, _, t in l if t is not None]
        ttl = statistics.median(ttls) if ttls else None
        half = l[0][0] + (l[-1][0] - l[0][0]) / 2
        old, new = {i for t, i, _ in l if t <= half}, {i for t, i, _ in l if t > half}
        fresh = len(new - old) / len(new) if new else 0
        sig = []
        if len(ips) >= min_ips:
            sig.append(f'{len(ips)} addresses')
        if len(nets) >= min_nets:
            sig.append(f'{len(nets)} unrelated networks')
        if ttl is not None and ttl <= max_ttl:
            sig.append(f'median TTL {ttl:.0f} s')
        if fresh >= .2 and len(ips) >= min_ips:
            sig.append(f'{fresh:.0%} of recent addresses are new')
        if len(ips) >= min_ips and len(nets) >= min_nets:
            out.append(dict(level='high' if len(sig) >= 3 else 'medium', domain=q, signals=sig, sample=ips[:8]))
    return sorted(out, key=lambda c: c['level'])


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('kind', choices=['web', 'dns'])
    ap.add_argument('logs', nargs='+')
    ap.add_argument('--allow', action='append', default=[], help='dns: domain to ignore, with subdomains (repeatable)')
    ap.add_argument('--min-ips', type=int)
    ap.add_argument('--json', action='store_true')
    a = ap.parse_args(argv)

    def lines():
        for p in a.logs:
            with open(p, encoding='utf-8', errors='replace') as f:
                yield from f
    r = web(lines(), a.min_ips or 4) if a.kind == 'web' else dns(lines(), a.allow, a.min_ips or 10)
    if a.json:
        print(json.dumps(r, indent=2))
        return
    print(f'{len(r)} {"rotating client(s)" if a.kind == "web" else "possible fast-flux name(s)"}')
    for c in r:
        head = f"{c['addresses']} addresses in {c['networks']} networks, {c['requests']} requests, {c['errors']:.0%} errors, {c['minutes']} min" \
            if a.kind == 'web' else c['domain']
        print(f"\n[{c['level'].upper()}] {head}")
        for s in c['signals']:
            print('  -', s)
        print('  addresses:', ', '.join((c.get('ips') or c['sample'])[:6]), '...')


if __name__ == '__main__':
    main()
