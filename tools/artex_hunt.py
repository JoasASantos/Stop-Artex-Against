#!/usr/bin/env python3
"""artex_hunt.py - find ARTEX (and similar AI attack agents) in web logs.

Reads combined logs (nginx/Apache) or JSON Lines, groups by client and adds up
signals. No fragile signal (User-Agent) is required: the score also comes from the
order of the bundled wordlist, the think-then-act rhythm, tool switching and decoys.

  python3 tools/artex_hunt.py access.log
  zcat access.log.*.gz | python3 tools/artex_hunt.py - --json > hunt.json
  python3 tools/artex_hunt.py access.log --decoy /.env.backup --blocklist out.txt

Standard library only. Read-only: it blocks nothing and makes no network calls.
"""
import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import re
import statistics
import sys
from collections import defaultdict
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parent.parent
COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<req>(?:[^"\\]|\\.)*)" (?P<st>\d{3}) \S+'
    r'(?: "(?:[^"\\]|\\.)*" "(?P<ua>(?:[^"\\]|\\.)*)")?')

UA_BRANDED = re.compile(r'(?<![a-z])(?:artex|artx)(?![a-z])|artexverify|scopeweaver|antifox|spa-api-recon', re.I)
# Other agentic frameworks that announce themselves (from ThreatDefence's feed, MIT).
UA_FRAMEWORK = re.compile(
    r'cyberstrikeai|hexstrike|nyxstrike|blitzstrike|redamon|neurosploit|cybermes[-/]|clearwing|clpz-|lazyown|aria-x/|pentestcopilot'
    r'|pentest-(?:ai|harness)[-/]|pentesterflow|pentestcode|agentic-bug-hunter|numasec'
    r'|vigilo-(?:greybox|preflight)|raptor security scanner|decepticon[-/]\w|autopt/\d|0security|openhack|pensar(?:bot|-apex)|chainreactors/', re.I)
UA_NORMA = re.compile(r'^(?:norma/\d)', re.I)
UA_FRIENDLY = re.compile(r'security-testing; authorized|recon-audit|authorized-pentest|security-scan', re.I)
CANARY = re.compile(
    r'zz_no_such_user|zzq\.nonexistent|zzzrandom\d|zzz[-_]nonexistent|nonexistent-i\d+|zz-no-such-key'
    r'|ARTEX[-_](?:WRITE_)?PROBE|artex-probe-|artex-wtest-|ARTX_PERSIST_OK|artex_control_marker'
    r'|state=notvalidb64!!|/zz\d{4,5}[a-z]/', re.I)
# '"alg":"none"' (none/None/NONE) at each of the three base64 alignments
JWT_NONE = re.compile(r'(?=eyJ)[\w-]{0,400}(?:ImFsZyI6Im5vbmUi|JhbGciOiJub25lI|iYWxnIjoibm9uZS|ImFsZyI6Ik5vbmUi|JhbGciOiJOb25lI|iYWxnIjoiTm9uZS|ImFsZyI6Ik5PTkUi|JhbGciOiJOT05FI|iYWxnIjoiTk9ORS)')
SPEC = re.compile(r'(?:openapi|swagger)[^/]*\.(?:json|ya?ml)$|/v\d/api-docs$|\.js\.map$|/redoc$', re.I)
API = re.compile(r'/(?:api|rest|graphql|v\d+)(?:/|$)', re.I)
ASSET = re.compile(r'\.(?:css|png|jpe?g|gif|svg|ico|woff2?|ttf|webp|avif)$', re.I)
FAMILIES = [(n, re.compile(p, re.I)) for n, p in [
    ('norma', r'^norma/'), ('curl', r'^curl/'), ('wget', r'^wget/'), ('python', r'python-(?:requests|urllib|httpx)|aiohttp'),
    ('go', r'^go-http-client'), ('ffuf', r'fuzz faster'), ('sqlmap', r'sqlmap'), ('nuclei', r'nuclei'),
    ('httpx', r'^httpx - '), ('nmap', r'nmap scripting'), ('api-recon', r'spa-api-recon'), ('headless', r'headlesschrome'),
    ('browser', r'^mozilla/')]]

# signal -> points. Tier A = strong on its own; B = behaviour; C = context only.
WEIGHTS = {
    'ua_branded': (60, 'A'), 'ua_framework': (60, 'A'), 'decoy_hit': (70, 'A'), 'canary_value': (50, 'A'), 'wordlist_order': (60, 'A'),
    'ua_norma': (45, 'A'), 'jwt_none': (25, 'B'), 'think_act_cadence': (30, 'B'), 'multi_tool': (30, 'B'), 'tls_many_uas': (30, 'B'),
    'spec_then_api': (20, 'B'), 'write_readback': (20, 'B'), 'pages_without_assets': (10, 'C'),
    'ua_friendly': (15, 'C'), 'error_burst': (15, 'C')}


def parse_ts(v):
    if isinstance(v, (int, float)):
        return float(v) / (1000 if v > 1e11 else 1)
    for f in ('%d/%b/%Y:%H:%M:%S %z',):
        try:
            return dt.datetime.strptime(v, f).timestamp()
        except ValueError:
            pass
    try:
        d = dt.datetime.fromisoformat(str(v).replace('Z', '+00:00'))
        return (d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)).timestamp()
    except ValueError:
        return None


def first(d, *names):
    for n in names:
        if d.get(n) not in (None, ''):
            return d[n]
    return ''


def parse_line(line):
    """Return dict(ip, ts, method, url, status, ua) or None."""
    line = line.strip()
    if line.startswith('{'):
        try:
            d = json.loads(line)
        except ValueError:  # Apache writes odd bytes as \\xhh, which is not JSON: do not let that hide a client
            try:
                d = json.loads(re.sub(r'\\x([0-9a-fA-F]{2})', r'\\u00\1', line))
            except ValueError:
                return None
        if not isinstance(d, dict):
            return None
        ip = first(d, 'client_ip', 'remote_addr', 'ClientIP', 'c_ip', 'src_ip', 'ip', 'client')
        ts = parse_ts(first(d, 'ts', 'time', 'timestamp', '@timestamp', 'EdgeStartTimestamp', 'time_iso8601'))
        url = first(d, 'uri', 'request_uri', 'ClientRequestURI', 'url', 'path')
        if not ip or ts is None or not url:
            return None
        try:
            status = int(first(d, 'status', 'EdgeResponseStatus', 'sc_status') or 0)
        except (TypeError, ValueError):
            status = 0
        return dict(ip=str(ip), ts=ts, url=str(url), status=status,
                    method=str(first(d, 'method', 'request_method', 'ClientRequestMethod') or 'GET').upper(),
                    ja4=str(first(d, 'ja4', 'JA4', 'ja3', 'JA3Hash')),
                    ua=str(first(d, 'user_agent', 'http_user_agent', 'ClientRequestUserAgent', 'ua')))
    m = COMBINED.match(line)
    if not m:
        return None
    parts = m['req'].split(' ')
    ts = parse_ts(m['ts'])
    if ts is None or len(parts) < 2:
        return None
    return dict(ip=m['ip'], ts=ts, method=parts[0].upper(), url=parts[1], status=int(m['st']), ua=m['ua'] or '', ja4='')


def load_order():
    p = ROOT / 'iocs' / 'wordlist_order.json'
    return json.loads(p.read_text())['lists'] if p.exists() else {}


def wordlist_order(paths, lists, window=60, need=25):
    """Count consecutive requests that advance in the order of ARTEX's wordlist.

    ffuf with N threads only shuffles nearby positions, so compare against the
    highest recent index and tolerate `window`. The list is ordered by theme, not
    alphabetically, so other wordlists holding the same words do not score.
    """
    best = (0, '')
    for name, idx in lists.items():
        run = top = 0
        seen = set()
        for p in paths:
            seg = p.rstrip('/').rsplit('/', 1)[-1].lower()
            i = idx.get(hashlib.sha256(seg.encode()).hexdigest()[:12])
            if i is None:
                run = max(0, run - 1)
                continue
            if i in seen:
                continue
            if run == 0 or abs(i - top) <= window:
                run, top = run + 1, max(top, i) if run else i
                seen.add(i)
            else:
                run, top, seen = 1, i, {i}
            if run > best[0]:
                best = (run, name)
    return best if best[0] >= need else None


def alphabetical(paths):
    s = [p.rsplit('/', 1)[-1].lower() for p in paths]
    pairs = list(zip(s, s[1:]))
    return bool(pairs) and sum(a <= b for a, b in pairs) / len(pairs) > 0.9


def cadence(ts, pause=8.0, longest=120.0):
    """Short bursts separated by regular pauses = the model thinking.

    Unit 42 measured bursts of 1-14 requests and pauses of 25-31 s. Faster models
    shorten the pause, so measure regularity, not the value. Single-request bursts
    (health checks, polling) do not count.
    """
    bursts, gaps, n = [], [], 1
    for a, b in zip(ts, ts[1:]):
        if b - a >= pause:
            bursts.append(n)
            n = 1
            if b - a <= longest:
                gaps.append(b - a)
        else:
            n += 1
    bursts.append(n)
    if len(gaps) < 6 or statistics.median(bursts) > 20 or len(set(bursts)) < 3 or statistics.mean(bursts) < 2:
        return None
    cv = statistics.pstdev(gaps) / statistics.mean(gaps)
    return (round(statistics.median(gaps), 1), round(cv, 2), len(bursts)) if cv <= 0.35 else None


def analyse(ip, ev, lists, decoys):
    ev.sort(key=lambda e: e['ts'])
    sig = {}
    fam = defaultdict(list)
    for e in ev:
        full = unquote(e['url'])
        path = urlsplit(e['url']).path or '/'
        e['path'] = path
        if UA_BRANDED.search(e['ua']):
            sig.setdefault('ua_branded', e['ua'][:120])
        elif UA_FRAMEWORK.search(e['ua']):
            sig.setdefault('ua_framework', e['ua'][:120])
        if UA_NORMA.search(e['ua']):
            sig.setdefault('ua_norma', e['ua'][:120])
        if UA_FRIENDLY.search(e['ua']):
            sig.setdefault('ua_friendly', e['ua'][:120])
        if CANARY.search(full):
            sig.setdefault('canary_value', full[:160])
        if JWT_NONE.search(full):
            sig.setdefault('jwt_none', path[:120])
        if path in decoys:
            sig.setdefault('decoy_hit', path)
        for n, rx in FAMILIES:
            if rx.search(e['ua']):
                fam[n].append(e['ts'])
                break
    paths = [e['path'] for e in ev]
    wl = wordlist_order(paths, lists)
    if wl and not alphabetical(paths):
        sig['wordlist_order'] = f'{wl[0]} paths in the order of {wl[1]}.txt'
    c = cadence([e['ts'] for e in ev])
    if c:
        sig['think_act_cadence'] = f'{c[2]} bursts, median pause {c[0]} s, variation {c[1]}'
    marks = sorted((t, n) for n, l in fam.items() for t in l)
    lo, best, cnt = 0, set(), defaultdict(int)
    for t, n in marks:
        cnt[n] += 1
        while t - marks[lo][0] > 3600:
            cnt[marks[lo][1]] -= 1
            lo += 1
        cur = {k for k, v in cnt.items() if v}
        if len(cur) > len(best):
            best = cur
    if len(best) >= 3 and len(best - {'browser'}) >= 2:
        sig['multi_tool'] = ', '.join(sorted(best)) + ' within 1 h'
    tls = defaultdict(set)
    for e in ev:
        if e['ja4']:
            tls[e['ja4']].update(n for n, rx in FAMILIES if rx.search(e['ua']))
    for j, names in tls.items():
        if len(names) >= 3:
            sig['tls_many_uas'] = f'one TLS fingerprint ({j[:40]}) behind ' + ', '.join(sorted(names))
    spec_t = None
    for e in ev:
        if SPEC.search(e['path']) and e['status'] < 400:
            spec_t = e['ts']
        elif spec_t is not None and e['ts'] - spec_t <= 120 and API.search(e['path']):
            sig.setdefault('spec_then_api', f"{e['path'][:80]} {e['ts'] - spec_t:.0f} s after the spec")
    rb = 0
    writes = {}
    for e in ev:
        if e['method'] in ('PUT', 'POST', 'PATCH') and 200 <= e['status'] < 300:
            writes[e['path']] = e['ts']
        elif e['method'] == 'GET' and e['ts'] - writes.get(e['path'], -9e9) <= 2:
            rb += 1
            del writes[e['path']]
    if rb >= 3:
        sig['write_readback'] = f'{rb} writes read back within 2 s'
    pages = {e['path'] for e in ev if e['status'] == 200 and not ASSET.search(e['path'])}
    if len(pages) >= 15 and not any(ASSET.search(p) for p in paths):
        sig['pages_without_assets'] = f'{len(pages)} pages, no static assets'
    per_min = defaultdict(lambda: [set(), 0])
    for e in ev:
        b = per_min[int(e['ts'] // 60)]
        b[0].add(e['path'])
        b[1] += 400 <= e['status'] < 500
    if any(len(b[0]) >= 100 and b[1] >= 50 for b in per_min.values()):
        sig['error_burst'] = '100+ paths and 50+ 4xx errors in 1 min'

    tiers = [WEIGHTS[s][1] for s in sig]
    score = min(100, sum(WEIGHTS[s][0] for s in sig))
    if 'A' in tiers and score >= 60:
        level = 'critical' if len(sig) >= 2 else 'high'
    elif tiers.count('B') >= 2 or 'A' in tiers:
        level = 'high' if score >= 50 else 'medium'
    elif sig:
        level = 'low'
    else:
        level = 'none'
    return dict(client=ip, level=level, score=score, requests=len(ev), signals=sig,
                first=dt.datetime.fromtimestamp(ev[0]['ts'], dt.timezone.utc).isoformat(timespec='seconds'),
                last=dt.datetime.fromtimestamp(ev[-1]['ts'], dt.timezone.utc).isoformat(timespec='seconds'),
                sample_paths=list(dict.fromkeys(paths))[:15],
                user_agents=list(dict.fromkeys(e['ua'][:160] for e in ev))[:8])


def hunt(lines, decoys=(), min_level='low'):
    by, total, bad = defaultdict(list), 0, 0
    for ln in lines:
        if not ln.strip():
            continue
        total += 1
        e = parse_line(ln)
        if e:
            by[e['ip']].append(e)
        else:
            bad += 1
    order = ['none', 'low', 'medium', 'high', 'critical']
    lists = load_order()
    res = [analyse(ip, ev, lists, set(decoys)) for ip, ev in by.items()]
    res = [r for r in res if order.index(r['level']) >= order.index(min_level)]
    res.sort(key=lambda r: (-order.index(r['level']), -r['score']))
    return dict(lines=total, unparsed=bad, clients=len(by), findings=res)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('logs', nargs='+', help='log files, or - for stdin')
    ap.add_argument('--decoy', action='append', default=[], help='decoy path nobody legitimate requests (repeatable)')
    ap.add_argument('--min-level', default='low', choices=['none', 'low', 'medium', 'high', 'critical'])
    ap.add_argument('--json', action='store_true')
    ap.add_argument('--blocklist', help='write the "critical" IPs (review before applying)')
    ap.add_argument('--allow', action='append', default=[], help='CIDR that never enters the blocklist (repeatable)')
    a = ap.parse_args(argv)

    def lines():
        for p in a.logs:
            if p == '-':
                yield from sys.stdin
            else:
                with open(p, encoding='utf-8', errors='replace') as f:
                    yield from f
    r = hunt(lines(), a.decoy, a.min_level)
    if a.blocklist:
        nets = [ipaddress.ip_network(c, strict=False) for c in a.allow]
        out = []
        for f in r['findings']:
            try:
                ip = ipaddress.ip_address(f['client'])
            except ValueError:
                continue
            if f['level'] == 'critical' and ip.is_global and not any(ip in n for n in nets):
                out.append(str(ip))
        Path(a.blocklist).write_text(''.join(x + '\n' for x in out))
    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
    else:
        print(f"{r['lines']} lines, {r['clients']} clients, {r['unparsed']} unrecognised lines")
        for f in r['findings']:
            print(f"\n[{f['level'].upper()}] {f['client']}  score {f['score']}  {f['requests']} req  {f['first']} -> {f['last']}")
            for k, v in f['signals'].items():
                print(f'   {k}: {v}')
    if r['lines'] and r['unparsed'] / r['lines'] > 0.5:
        print('WARNING: more than half of the lines were not recognised; check the log format.', file=sys.stderr)
        return 2
    return 1 if any(f['level'] in ('high', 'critical') for f in r['findings']) else 0


if __name__ == '__main__':
    sys.exit(main())
