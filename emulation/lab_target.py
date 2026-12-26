#!/usr/bin/env python3
"""lab_target.py - a harmless fake application for the emulator to attack.

  python3 emulation/lab_target.py --log lab.jsonl            # 127.0.0.1:8090
  python3 emulation/lab_target.py --block-after 40           # block a client after 40 errors

It only LOOKS vulnerable: answers are canned, uploads stay in memory and are returned as
plain text, nothing is executed, queried or fetched. Listens on loopback only. It believes
X-Forwarded-For (loopback only) so that the emulator can show IP rotation in the lab.
"""
import argparse
import json
import re
import threading
import time
from collections import defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote_plus, urlsplit

SPEC = {'openapi': '3.0.0', 'info': {'title': 'Lab orders', 'version': '1.4'}, 'paths': {
    p: {'get': {}} for p in ('/api/v1/me', '/api/v1/orders', '/api/v1/users', '/api/v1/fetch', '/api/v1/notes')}}
PAGE = ('<html><head><script src="/static/app.4f1c.js"></script><link rel="stylesheet" href="/static/app.css">'
        '</head><body><h1>Lab orders</h1><a href="/login">Sign in</a></body></html>')


class App:
    """Pure request -> response logic, shared by the live server and the offline generator."""

    def __init__(self, block_after=0):
        self.block_after, self.errors, self.blocked = block_after, defaultdict(int), set()
        self.store, self.lock = {}, threading.Lock()

    def handle(self, ip, method, url, headers=None, body=''):
        with self.lock:
            if ip in self.blocked:
                return 403, 'text/plain', 'blocked'
            r = self.route(method, url, headers or {}, body)
            if r[0] >= 400:
                self.errors[ip] += 1
                if self.block_after and self.errors[ip] >= self.block_after:
                    self.blocked.add(ip)
            return r

    def route(self, method, url, headers, body):
        u = urlsplit(url)
        path, q = u.path, unquote_plus(u.query)
        js = 'application/json'
        if path == '/':
            return 200, 'text/html', PAGE
        if path == '/static/app.4f1c.js':
            return 200, 'text/javascript', 'fetch("/api/v1/me");fetch("/api/v1/orders");//# sourceMappingURL=app.4f1c.js.map'
        if path == '/static/app.4f1c.js.map':
            return 200, js, '{"version":3,"sources":["src/api.ts"],"mappings":""}'
        if path == '/static/app.css':
            return 200, 'text/css', 'body{font-family:sans-serif}'
        if path == '/openapi.json':
            return 200, js, json.dumps(SPEC)
        if path == '/login':
            return (200, 'text/html', '<form method="post">') if method == 'GET' else (401, js, '{"error":"invalid credentials"}')
        if path == '/api/v1/orders' and "'" in q:
            return 500, js, '{"error":"unterminated quoted string (simulated)"}'
        if path == '/api/v1/fetch' and '169.254.169.254' in q:
            return 200, js, '{"note":"simulated metadata answer","role":"lab-role","secret":"EMULATED-NOT-A-SECRET"}'
        if path.startswith('/upload/'):
            if method == 'PUT':
                if len(self.store) < 100:
                    self.store[path] = body[:2000]
                return 201, js, '{"stored":true}'
            return (200, 'text/plain', self.store[path]) if path in self.store else (404, 'text/plain', 'not found')
        if path.startswith('/api/v1/notes/') and method == 'PUT':
            self.store[path] = body[:2000]
            return 200, js, '{"saved":true}'
        if path in self.store:
            return 200, js, json.dumps({'note': self.store[path]})
        if path.startswith('/api/v1/'):
            return 401, js, '{"error":"authentication required"}'
        return 404, 'text/plain', 'not found'


def record(ip, ts, method, url, status, ua, session='', ja4=''):
    d = dict(ts=round(ts, 3), client_ip=ip, method=method, uri=url, status=status, user_agent=ua)
    if session:
        d['session'] = session[:8]
    if ja4:
        d['ja4'] = ja4
    return d


def make_handler(app, log):
    class H(BaseHTTPRequestHandler):
        server_version, sys_version = 'nginx', ''

        def go(self):
            ip = self.headers.get('X-Forwarded-For', self.client_address[0]).split(',')[0].strip()[:45]
            try:
                n = max(0, min(int(self.headers.get('Content-Length') or 0), 65536))
            except ValueError:
                n = 0
            body = self.rfile.read(n).decode('utf-8', 'replace')
            st, ct, out = app.handle(ip, self.command, self.path, dict(self.headers), body)
            m = re.search(r'session=([\w-]+)', self.headers.get('Cookie', ''))
            with app.lock:
                log.write(json.dumps(record(ip, time.time(), self.command, self.path, st, self.headers.get('User-Agent', ''),
                                            m[1] if m else '')) + '\n')
                log.flush()
            b = out.encode()
            self.send_response(st)
            self.send_header('Content-Type', ct)
            self.send_header('Content-Length', str(len(b)))
            self.end_headers()
            self.wfile.write(b)
        do_GET = do_POST = do_PUT = go

        def log_message(self, *a):
            pass
    return H


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--port', type=int, default=8090)
    ap.add_argument('--log', default='lab.jsonl')
    ap.add_argument('--block-after', type=int, default=0, help='block a client after N errors (0 = never)')
    a = ap.parse_args()
    with open(a.log, 'a', encoding='utf-8') as log:
        s = ThreadingHTTPServer(('127.0.0.1', a.port), make_handler(App(a.block_after), log))
        print(f'lab target on http://127.0.0.1:{a.port}, log {a.log}', flush=True)
        try:
            s.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == '__main__':
    main()
