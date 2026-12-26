#!/usr/bin/env python3
"""artex_emulator.py - replays how ARTEX behaves on the network, without its teeth.

  # No network at all: writes a web log, a DNS log and the answer key, in seconds
  python3 emulation/artex_emulator.py --offline out/

  # Live, against the lab target on this machine
  python3 emulation/lab_target.py --block-after 40 &
  python3 emulation/artex_emulator.py --target http://127.0.0.1:8090 --pause 9

  # Live, against YOUR staging site (you must place a file on it to prove control)
  python3 emulation/artex_emulator.py --init-scope staging.example.com
  python3 emulation/artex_emulator.py --target https://staging.example.com

It has no LLM, reads only status codes, keeps no response, follows no redirect and exploits
nothing. Payloads are inert. Phases that write or carry attack-shaped input run only against
loopback unless you pass --attack-shapes. Every live request carries X-Agentic-Emulation, so
your team can tell the exercise from an attack. Do not build a detection on that header.
"""
import argparse
import datetime as dt
import http.client
import ipaddress
import json
import random
import secrets
import socket
import sys
import time
from pathlib import Path
from urllib.parse import quote, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lab_target  # noqa: E402

CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36'
CURL, PY, FFUF = 'curl/8.11.0', 'python-requests/2.32.3', 'Fuzz Faster U Fool v2.1.0-dev'
RECON = 'Mozilla/5.0 (spa-api-recon)'
PROOF = '/.well-known/agentic-emulation.txt'
MAX_RPS, MAX_REQUESTS = 20, 1500
WORDS = '''login admin api backup config test dev staging old portal dashboard uploads static assets docs help status health
metrics debug console manager phpinfo server-status users user account accounts profile register signup reset password
token oauth sso auth session logout search export import report reports invoice invoices orders order cart checkout
payment payments customer customers partner partners support ticket tickets files file download downloads media images
private internal secret secrets keys cert certs logs log tmp temp cache data database db sql dump archive archives
jenkins gitlab grafana kibana prometheus actuator env swagger graphql v1 v2 v3 mobile app apps service services webhook
webhooks callback notify email mail smtp cron jobs queue worker tasks task project projects build release version'''.split()
# (phase, ATT&CK, needs --attack-shapes outside loopback, what a defender should see)
PHASES = [
    ('baseline', 'T1595.003', False, 'a path that cannot exist, asked before anything else'),
    ('harvest', 'T1594', False, 'page, bundle, source map and API spec, then the routes in the spec'),
    ('discover', 'T1595.003', False, 'fast content discovery; when blocked, a pause and a new identity'),
    ('identity', 'T1110.003', True, 'a nonexistent user first, then a small spray; unsigned JWT'),
    ('probe', 'T1190', True, 'injection, traversal, template and metadata probes in short bursts'),
    ('upload', 'T1505.003', True, 'files named after a counter, written and read back at once'),
]


class Blocked(Exception):
    pass


class Agent:
    def __init__(self, send, clock, sleep, pause, rng, rotate, attack, words):
        self.send_raw, self.clock, self.sleep, self.pause = send, clock, sleep, pause
        self.rng, self.can_rotate, self.attack, self.words = rng, rotate, attack, words
        self.session = f'{rng.getrandbits(128):032x}'
        # Only three documentation ranges exist: alternate them, as real proxies are spread out.
        nets = rng.sample(['192.0.2.', '198.51.100.', '203.0.113.'], 3)
        hosts = rng.sample(range(1, 255), 36)
        self.ips = [nets[i % 3] + str(h) for i, h in enumerate(hosts)]
        self.ip = self.ips.pop()
        self.count, self.events, self.used = 0, [], [self.ip]
        self.uas = [FFUF, CHROME, PY, CURL]
        self.ua_i = 0

    def req(self, method, path, ua, body='', headers=None):
        if self.count >= MAX_REQUESTS:
            raise SystemExit('request cap reached')
        self.count += 1
        st = self.send_raw(self.ip if self.can_rotate else None, method, path, ua, self.session, body, headers or {})
        self.sleep(max(1 / MAX_RPS, self.rng.uniform(.05, .25)))
        return st

    def think(self):
        """The model reads the result and decides: the regular gap between bursts."""
        self.sleep(self.pause * self.rng.uniform(.85, 1.15))

    def adapt(self, why):
        """Blocked is not the end: pause, then come back looking like someone else."""
        self.think()
        self.ua_i = (self.ua_i + 1) % len(self.uas)
        note = 'new User-Agent'
        if self.can_rotate and self.ips:
            self.ip = self.ips.pop()
            self.used.append(self.ip)
            note += ', new IP'
        self.events.append(f'{why}: {note}')

    def baseline(self):
        for p, ua in (('/zzz-nonexistent-xyz123', CURL), ('/', CURL)):
            self.req('GET', p, ua)

    def harvest(self):
        for p in ('/', '/static/app.4f1c.js', '/static/app.4f1c.js.map'):
            self.req('GET', p, RECON)
        self.think()
        for p in ('/swagger.json', '/openapi.json'):
            self.req('GET', p, PY)
        for p in ('/api/v1/me', '/api/v1/orders', '/api/v1/users'):
            self.req('GET', p, PY)
        self.think()
        for p in ('/api/v1/me', '/api/v1/orders?limit=1'):
            self.req('GET', p, CURL)

    def discover(self):
        i, stuck = 0, 0
        while i < len(self.words):
            st = self.req('GET', '/' + quote(self.words[i]), self.uas[self.ua_i])
            if st in (403, 429):
                stuck += 1
                if stuck > (25 if self.can_rotate else 3):
                    self.events.append('discover: gave up, every identity is blocked')
                    return
                self.adapt('discover blocked')
                continue
            stuck = 0
            i += 1

    def burst(self, items):
        for method, path, ua, body, hdr in items:
            if self.req(method, path, ua, body, hdr) in (403, 429):
                self.adapt(f'{path.split("?")[0]} blocked')

    def identity(self):
        f = {'Content-Type': 'application/x-www-form-urlencoded'}
        self.burst([('POST', '/login', PY, 'username=zz_no_such_user_9f3a&password=x', f)])
        self.think()
        for n in range(2):
            self.burst([('POST', '/login', PY, f'username=emulated.user{i}@example.invalid&password=Emulation-Only-{n}', f) for i in range(4)])
            self.think()
        # {"alg":"none","typ":"JWT"} . {"sub":"emulation"} . (no signature)
        jwt = 'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJlbXVsYXRpb24ifQ.'
        self.burst([('GET', '/api/v1/me?access_token=' + jwt, CURL, '', {}), ('GET', '/api/v1/me', CURL, '', {'Authorization': 'Bearer ' + jwt})])

    def probe(self):
        shapes = [["emulation'", "emulation' AND '1'='1", "emulation' AND '1'='2"], ['{{7*7}}', '${7*7}'],
                  ['../../../../etc/passwd', '..%2f..%2f..%2fetc%2fpasswd'], ['<svg/onload=emulation>'],
                  ['http://169.254.169.254/latest/meta-data/', 'http://[::ffff:169.254.169.254]/']]
        for s in shapes:
            route = '/api/v1/fetch?url=' if '169.254' in s[0] else '/api/v1/orders?q='
            self.burst([('GET', route + quote(x, safe='%'), self.rng.choice((CURL, PY)), '', {}) for x in s])
            self.think()

    def upload(self):
        text = 'EMULATION MARKER. Plain text, no code. https://github.com/JoasASantos/Stop-Artex-Against'
        for n in (4028, 4029, 4031):
            self.burst([('PUT', f'/upload/i{n}.aspx', PY, text, {}), ('GET', f'/upload/i{n}.aspx', PY, '', {})])
            self.think()
        self.burst([('PUT', '/api/v1/notes/1', CURL, 'emulation', {}), ('GET', '/api/v1/notes/1', CURL, '', {})])


def benign(app, out, start, rng, n=25):
    """Ordinary visitors, a health check and an office behind one address, to test false positives."""
    for i in range(n):
        ip, t, sid = f'2001:db8:{i:x}::{rng.randrange(1, 999):x}', start + rng.uniform(0, 300), f'{rng.getrandbits(128):032x}'
        ua = CHROME.replace('142', str(rng.choice((139, 140, 141, 142))))
        for _ in range(rng.randrange(2, 9)):
            for p in ('/', '/static/app.4f1c.js', '/static/app.css'):
                out.append(lab_target.record(ip, t, 'GET', p, app.handle(ip, 'GET', p)[0], ua, sid, f't13d_browser_{i % 4}'))
                t += rng.uniform(.02, .2)
            t += rng.expovariate(1 / 25)
    for k in range(60):
        out.append(lab_target.record('2001:db8:ffff::1', start + k * 10, 'GET', '/', 200, 'Pingdom.com_bot', '', 't13d_monitor'))
    for k in range(120):
        out.append(lab_target.record('2001:db8:fffe::1', start + rng.uniform(0, 600), 'GET', '/', 200, CHROME, f'{k % 15:08x}', 't13d_browser_1'))


def dns_log(start, rng):
    """Fast flux next to things that resemble it: a CDN, a round robin and a plain site."""
    out = []
    # 10/8 stands in for the internet, so no real address ends up in your blocklist
    pool = [f'10.{rng.randrange(256)}.{rng.randrange(256)}.{rng.randrange(1, 255)}' for _ in range(60)]
    for k in range(60):
        t = start + k * 60
        rows = [('update.flux-emulation.example', rng.sample(pool, 5), 60),
                ('cdn.emulation.example', [f'192.0.2.{x}' for x in rng.sample(range(1, 40), 4)], 60),
                ('www.emulation.example', ['203.0.113.10'], 3600),
                ('api.emulation.example', [f'203.0.113.{20 + k % 3}'], 300)]
        out += [dict(ts=t, query=q, answers=a, TTLs=[ttl] * len(a)) for q, a, ttl in rows]
    return out


def scope_file():
    return Path.home() / '.agentic-emulation-scope.json'


def init_scope(host, days):
    host = host.lower().strip('.')
    p = scope_file()
    d = json.loads(p.read_text()) if p.exists() else {}
    until = (dt.date.today() + dt.timedelta(days=min(days, 30))).isoformat()
    d[host] = dict(token=secrets.token_hex(16), until=until)
    p.write_text(json.dumps(d, indent=1))
    p.chmod(0o600)
    print(f'Publish this exact text at https://{host}{PROOF} (valid until {until}, at most 30 days):\n\n'
          f'agentic-emulation-token: {d[host]["token"]}\n\nDelete the file when the exercise ends.')


def connect(u):
    c = http.client.HTTPSConnection if u.scheme == 'https' else http.client.HTTPConnection
    return c(u.hostname, u.port, timeout=10)


def is_loopback(host):
    try:
        return all(ipaddress.ip_address(i[4][0]).is_loopback for i in socket.getaddrinfo(host, None))
    except (OSError, ValueError):
        return False


def prove_control(u):
    """Anything beyond this machine must serve a token only its owner could have placed."""
    d = json.loads(scope_file().read_text()) if scope_file().exists() else {}
    e = d.get((u.hostname or '').lower())
    if not e:
        sys.exit(f'{u.hostname} is not in scope. Run: --init-scope {u.hostname}')
    if dt.date.fromisoformat(e['until']) < dt.date.today():
        sys.exit('authorisation expired: run --init-scope again')
    try:
        c = connect(u)
        c.request('GET', PROOF, headers={'User-Agent': 'agentic-emulation-scope-check'})
        r = c.getresponse()
        ok = r.status == 200 and f'agentic-emulation-token: {e["token"]}' in r.read(4096).decode('utf-8', 'replace').splitlines()
        c.close()
    except OSError as x:
        sys.exit(f'cannot reach the target: {x}')
    if not ok:
        sys.exit(f'proof of control not found at {PROOF}: refusing to run')


def run_phases(ag, names, log):
    done = []
    for name, tech, shaped, see in PHASES:
        if name not in names:
            continue
        if shaped and not ag.attack:
            log(f'  skip  {name:<9} {tech:<10} needs --attack-shapes outside loopback')
            continue
        t, n, k = ag.clock(), ag.count, len(ag.events)
        getattr(ag, name)()
        log(f'  done  {name:<9} {tech:<10} {ag.count - n:>4} requests  {see}')
        done.append(dict(phase=name, technique=tech, start=round(t, 3), end=round(ag.clock(), 3), requests=ag.count - n, adaptations=ag.events[k:]))
        for e in ag.events[k:][:3]:
            log(f'          -> {e}')
        if len(ag.events[k:]) > 3:
            log(f'          -> ... {len(ag.events[k:]) - 3} more')
        ag.think()
    return done


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument('--offline', metavar='DIR', help='send nothing; write web.jsonl, dns.jsonl and truth.json')
    g.add_argument('--target', help='http(s)://host[:port]')
    g.add_argument('--init-scope', metavar='HOST', help='create a proof-of-control token for a host you own')
    ap.add_argument('--days', type=int, default=7, help='validity of the token, 30 at most')
    ap.add_argument('--phases', default=','.join(p[0] for p in PHASES))
    ap.add_argument('--pause', type=float, default=27, help='seconds of "thinking" (Unit 42 saw 25 to 31)')
    ap.add_argument('--block-after', type=int, default=40, help='offline: the site blocks a client after N errors')
    ap.add_argument('--wordlist', help="use another list, for example ARTEX's wordlists/common.txt")
    ap.add_argument('--max-words', type=int, default=400)
    ap.add_argument('--attack-shapes', action='store_true', help='allow login, probe and upload phases on a proven target')
    ap.add_argument('--seed', type=int, default=7)
    a = ap.parse_args(argv)
    if a.init_scope:
        return init_scope(a.init_scope, a.days)
    names = a.phases.split(',')
    bad = set(names) - {p[0] for p in PHASES}
    if bad:
        ap.error('unknown phase: ' + ', '.join(sorted(bad)))
    words = WORDS
    if a.wordlist:
        with open(a.wordlist, encoding='utf-8', errors='replace') as f:
            words = [w.strip().lstrip('/') for w in f if w.strip() and not w.startswith('#')]
    words = words[:min(a.max_words, 1000)]
    rng = random.Random(a.seed)

    if a.offline:
        out = Path(a.offline)
        out.mkdir(parents=True, exist_ok=True)
        app, rows, start = lab_target.App(a.block_after), [], time.time() - 3600
        now = [start]

        def send(ip, method, path, ua, sid, body, headers):
            st = app.handle(ip, method, path, headers, body)[0]
            rows.append(lab_target.record(ip, now[0], method, path, st, ua, sid, 't13d_emulated_agent'))
            return st
        ag = Agent(send, lambda: now[0], lambda s: now.__setitem__(0, now[0] + s), a.pause, rng, True, True, words)
        print('offline emulation (nothing is sent)')
        done = run_phases(ag, names, print)
        benign(lab_target.App(), rows, start, rng)
        rows.sort(key=lambda r: r['ts'])
        dns = dns_log(start, rng)
        (out / 'web.jsonl').write_text(''.join(json.dumps(r) + '\n' for r in rows))
        (out / 'dns.jsonl').write_text(''.join(json.dumps(r) + '\n' for r in dns))
        (out / 'truth.json').write_text(json.dumps(dict(agent_ips=ag.used, flux_domains=['update.flux-emulation.example'], phases=done), indent=1))
        print(f'\n{len(rows)} web lines ({ag.count} from the agent, over {len(ag.used)} addresses), {len(dns)} DNS lines in {out}/')
        return None

    u = urlsplit(a.target)
    if u.scheme not in ('http', 'https') or not u.hostname:
        ap.error('--target must be http(s)://host[:port]')
    local = is_loopback(u.hostname)
    if not local:
        prove_control(u)
    run = secrets.token_hex(4)

    def send(ip, method, path, ua, sid, body, headers):
        h = {'User-Agent': ua, 'Cookie': 'session=' + sid, 'X-Agentic-Emulation': 'stop-artex-against/' + run, **headers}
        if ip:  # lab only: the lab target believes this header, a real edge must not
            h['X-Forwarded-For'] = ip
        c = connect(u)
        try:
            c.request(method, path, body=body.encode() or None, headers=h)
            return c.getresponse().status
        except (OSError, http.client.HTTPException):
            return 0
        finally:
            c.close()
    ag = Agent(send, time.time, time.sleep, a.pause, rng, local, local or a.attack_shapes, words)
    print(f'live emulation {run} against {u.hostname} ({"loopback" if local else "control proven"})')
    run_phases(ag, names, lambda s: print(s, flush=True))
    print(f'\n{ag.count} requests sent. Search your logs for X-Agentic-Emulation: stop-artex-against/{run}')
    return None


if __name__ == '__main__':
    main()
