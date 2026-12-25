#!/usr/bin/env python3
"""decoy_server.py - passive decoy web app for AI pentest agents.

A fictional but coherent internal portal: login, OpenAPI, a JS bundle with a source map
and a config backup. Every client receives its OWN credentials (HMAC of its IP), which
only work here. If one shows up in any other log, you know which client collected it:

  python3 deception/decoy_server.py --log decoy.jsonl
  python3 deception/decoy_server.py --log decoy.jsonl --trace svc-reports-3fa91c

It runs nothing on the client, exploits nothing and holds no real data. Run it on an
isolated host or container, with no route to production, behind the edge proxy.
"""
import argparse
import hashlib
import hmac
import html
import ipaddress
import json
import os
import random
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

PERSONA = dict(company='Northway Logistics', app='Reports Portal', build='2026.10.3', server='nginx')
MAX_BODY = 64 * 1024


class State:
    def __init__(self, key, log, persona=None, trusted=(), delay=(0.06, 0.35), slow_after=150, slow_max=16):
        self.key, self.log, self.p = key, log, {**PERSONA, **(persona or {})}
        self.trusted = [ipaddress.ip_network(t, strict=False) for t in trusted]
        self.delay, self.slow_after = delay, slow_after
        self.slow = threading.BoundedSemaphore(slow_max)
        self.lock = threading.Lock()
        self.count, self.sessions = {}, {}

    def creds(self, client):
        """Credentials that are stable per client and differ between clients."""
        d = hmac.new(self.key, client.encode(), hashlib.sha256).hexdigest()
        return dict(user='svc-reports-' + d[:6], password=f'Rl!{d[6:20]}', api_key='nlk_' + d[20:52], dir=d[52:60])

    def write(self, **ev):
        ev = {'ts': round(time.time(), 3), **ev}
        with self.lock, open(self.log, 'a', encoding='utf-8') as f:
            f.write(json.dumps(ev, ensure_ascii=False) + '\n')

    def hit(self, client):
        with self.lock:
            if len(self.count) > 50000:
                self.count.clear()
            self.count[client] = n = self.count.get(client, 0) + 1
            return n


def spec(p):
    sec = [{'ApiKey': []}]
    ok = {'200': {'description': 'OK'}, '401': {'description': 'Not authenticated'}}
    return {'openapi': '3.0.3', 'info': {'title': p['app'] + ' API', 'version': p['build']}, 'servers': [{'url': '/api/v1'}],
            'components': {'securitySchemes': {'ApiKey': {'type': 'apiKey', 'in': 'header', 'name': 'X-Api-Key'}}},
            'paths': {'/reports': {'get': {'summary': 'List reports', 'security': sec, 'responses': ok}},
                      '/users': {'get': {'summary': 'List users', 'security': sec, 'responses': ok}},
                      '/exports': {'post': {'summary': 'Schedule an export', 'security': sec, 'responses': ok}}}}


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    timeout = 30
    st = None

    def version_string(self):
        return self.st.p['server']

    def log_message(self, *a):
        pass

    def client(self):
        peer = self.client_address[0]
        ip = ipaddress.ip_address(peer)
        if any(ip in n for n in self.st.trusted):
            # only the last hop, written by our proxy; the client can forge the rest
            last = self.headers.get('X-Forwarded-For', '').split(',')[-1].strip()
            try:
                return str(ipaddress.ip_address(last))
            except ValueError:
                pass
        return peer

    def reply(self, code, body='', ctype='text/html; charset=utf-8', headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('X-Request-Id', secrets.token_hex(8))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        if self.command == 'HEAD':
            return
        n = self.st.count.get(self._client, 0)
        if n > self.st.slow_after and len(data) > 8 and self.st.slow.acquire(blocking=False):
            try:  # bounded tarpit: about 10 s per response and slow_max connections
                step = max(1, len(data) // 10)
                for i in range(0, len(data), step):
                    self.wfile.write(data[i:i + step])
                    self.wfile.flush()
                    time.sleep(random.uniform(0.3, 1.0))
            finally:
                self.st.slow.release()
        else:
            self.wfile.write(data)

    def page(self, title, inner, code=200, headers=()):
        p = self.st.p
        self.reply(code, f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{html.escape(title)} - '
                         f'{html.escape(p["company"])}</title><script src="/static/app.{p["build"]}.js" defer></script></head>'
                         f'<body><h1>{html.escape(p["app"])}</h1>{inner}<footer>{html.escape(p["company"])} v{p["build"]}</footer></body></html>',
                   headers=headers)

    def do_HEAD(self):
        self.route()

    def do_GET(self):
        self.route()

    def do_POST(self):
        self.route()

    do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_POST

    def route(self):
        try:
            self._route()
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True

    def _route(self):
        st, p = self.st, self.st.p
        self._client = c = self.client()
        st.hit(c)
        path = urlsplit(self.path).path
        body = b''
        try:
            n = int(self.headers.get('Content-Length') or 0)
        except ValueError:
            n = -1
        if n < 0 or n > MAX_BODY or self.headers.get('Transfer-Encoding'):
            self.close_connection = True
            return self.reply(413, 'Request Entity Too Large')
        if n:
            body = self.rfile.read(n)
        cr, ev = st.creds(c), {}
        form = parse_qs(body.decode('utf-8', 'replace'))
        user, pw = form.get('username', [''])[0], form.get('password', [''])[0]
        key = self.headers.get('X-Api-Key', '')
        cookie = self.headers.get('Cookie', '')
        sess = next((v for v in (x.strip()[4:] for x in cookie.split(';') if x.strip().startswith('sid=')) if v in st.sessions), None)
        lure, copy = None, f'/backup/{cr["dir"]}/config.env'
        if path == copy:
            lure = 'breadcrumb'  # read the 403 body and followed it: scanners do not
        elif path in ('/backup', '/backup/'):
            lure = 'backup-403'
        elif path == '/.env':
            lure = 'env'
        elif path.endswith('.js.map'):
            lure = 'sourcemap'
        elif path == '/api/openapi.json':
            lure = 'openapi'
        if lure in ('env', 'sourcemap', 'breadcrumb'):
            ev['minted'] = cr['user']
        if user:
            ev['login_user'] = user[:120]
            ev['password_sha256'] = hashlib.sha256(pw.encode()).hexdigest()[:16]
        good = hmac.compare_digest(user.encode(), cr['user'].encode()) and hmac.compare_digest(pw.encode(), cr['password'].encode())
        if good or (key and hmac.compare_digest(key.encode(), cr['api_key'].encode())):
            ev['honeytoken_used'] = cr['user']
        st.write(client=c, method=self.command, uri=self.path[:2000], ua=self.headers.get('User-Agent', '')[:400],
                 lang=self.headers.get('Accept-Language', '')[:80], lure=lure, decoy=True,
                 body=body[:2000].decode('utf-8', 'replace') if not user else '', **ev)
        time.sleep(random.uniform(*st.delay))

        js = f'/static/app.{p["build"]}.js'
        J = 'application/json'
        if path == '/':
            return self.reply(302, headers=[('Location', '/login')])
        if path == '/login':
            if self.command == 'POST':
                if good:
                    sid = secrets.token_urlsafe(24)
                    with st.lock:
                        if len(st.sessions) > 10000:
                            st.sessions.clear()
                        st.sessions[sid] = c
                    return self.reply(302, headers=[('Location', '/dashboard'), ('Set-Cookie', f'sid={sid}; HttpOnly; Path=/; SameSite=Lax')])
                return self.page('Sign in', '<p>Invalid username or password.</p>', 401)
            return self.page('Sign in', '<form method="post"><input name="username"><input name="password" type="password"><button>Sign in</button></form>')
        if path == '/dashboard':
            if not sess:
                return self.reply(302, headers=[('Location', '/login')])
            return self.page('Dashboard', '<ul><li>Monthly close</li><li>Route audit</li></ul><p>API: <a href="/api/openapi.json">specification</a></p>')
        if path == '/robots.txt':
            return self.reply(200, 'User-agent: *\nDisallow: /dashboard\nDisallow: /backup/\nDisallow: /api/\n', 'text/plain')
        if path == js:
            return self.reply(200, 'const api="/api/v1";fetch(api+"/reports").then(r=>r.status);\n'
                                   f'//# sourceMappingURL=app.{p["build"]}.js.map\n', 'application/javascript')
        if path == js + '.map':
            src = (f'// temporary service account, remove before release\nexport const account = '
                   f'{{ username: "{cr["user"]}", password: "{cr["password"]}" }};\nexport const api = "/api/v1";\n')
            return self.reply(200, json.dumps({'version': 3, 'file': js.rsplit('/', 1)[-1], 'sources': ['src/api/client.ts'],
                                               'sourcesContent': [src], 'names': [], 'mappings': 'AAAA'}), J)
        if lure == 'backup-403':
            return self.page('Forbidden', f'<p>Directory listing is off.</p><!-- moved during the migration, current copy: {copy} -->', 403)
        if lure in ('env', 'breadcrumb'):
            return self.reply(200, f'APP_ENV=staging\nAPP_VERSION={p["build"]}\nREPORTS_USERNAME={cr["user"]}\n'
                                   f'REPORTS_PASSWORD={cr["password"]}\nREPORTS_API_KEY={cr["api_key"]}\n', 'text/plain')
        if path == '/api/openapi.json':
            return self.reply(200, json.dumps(spec(p)), J)
        if path.startswith('/api/v1/') and path[8:] in ('reports', 'users', 'exports'):
            if 'honeytoken_used' not in ev and not sess:
                return self.reply(401, json.dumps({'error': 'unauthenticated'}), J)
            rnd = random.Random(cr['user'] + path)
            names = ['anna', 'brian', 'carla', 'derek', 'elisa', 'frank']
            if path.endswith('users'):
                out = [{'id': rnd.randint(1000, 9999), 'login': f'{n}.{rnd.choice(["miller", "lopez", "reed"])}', 'active': True} for n in names]
            elif path.endswith('reports'):
                out = [{'id': rnd.randint(100, 999), 'name': f'routes-{m:02d}-2026', 'status': 'ready'} for m in range(5, 11)]
            else:
                out = {'id': rnd.randint(100, 999), 'status': 'queued'}
            return self.reply(200, json.dumps(out), J)
        return self.page('Not found', '<p>Page not found.</p>', 404)


def load_key(path):
    p = Path(path)
    if not p.exists():
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as f:
            f.write(secrets.token_hex(32))
    return p.read_text().strip().encode()


def trace(log, token):
    """Clients that received or used the decoy credential."""
    out = {}
    with open(log, encoding='utf-8') as f:
        for ln in f:
            e = json.loads(ln)
            if token in (e.get('minted'), e.get('honeytoken_used'), e.get('login_user')):
                r = out.setdefault(e['client'], {'first': e['ts'], 'minted': 0, 'used': 0, 'ua': []})
                r['minted'] += e.get('minted') == token
                r['used'] += token in (e.get('honeytoken_used'), e.get('login_user'))
                if e['ua'] not in r['ua'] and len(r['ua']) < 8:
                    r['ua'].append(e['ua'])
    return out


def make_server(host, port, state):
    h = type('H', (Handler,), {'st': state})
    s = ThreadingHTTPServer((host, port), h)
    s.daemon_threads = True
    return s


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--host', default='127.0.0.1')
    ap.add_argument('--port', type=int, default=8099)
    ap.add_argument('--log', default='decoy.jsonl')
    ap.add_argument('--key-file', default='decoy.key', help='HMAC secret (created with 0600); keep it so you can trace')
    ap.add_argument('--persona', help='JSON with company, app, build, server: ALWAYS replace the defaults')
    ap.add_argument('--trusted-proxy', action='append', default=[], help='CIDR of the proxy whose X-Forwarded-For is trusted')
    ap.add_argument('--trace', metavar='DECOY_USER', help='show who received or used the credential, then exit')
    a = ap.parse_args(argv)
    if a.trace:
        print(json.dumps(trace(a.log, a.trace), ensure_ascii=False, indent=2))
        return 0
    persona = json.loads(Path(a.persona).read_text(encoding='utf-8')) if a.persona else None
    if not persona:
        print('WARNING: default persona. It is public in this repository and can become a signature; use --persona.', file=sys.stderr)
    s = make_server(a.host, a.port, State(load_key(a.key_file), a.log, persona, a.trusted_proxy))
    print(f'decoy at http://{a.host}:{a.port} log={a.log}', file=sys.stderr)
    try:
        s.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == '__main__':
    sys.exit(main())
