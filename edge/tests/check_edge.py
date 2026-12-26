#!/usr/bin/env python3
"""check_edge.py - starts a fake app and a fake decoy, then checks where the edge sends traffic.

  python3 edge/tests/check_edge.py https://127.0.0.1 [--rate-limit]
"""
import http.client
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


def backend(name, port):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            b = f"{name} xff={self.headers.get('X-Forwarded-For', '')}".encode()
            self.send_response(200)
            self.send_header('Content-Length', str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def log_message(self, *a):
            pass
    s = ThreadingHTTPServer(('127.0.0.1', port), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()


def main():
    u, up = urlsplit(sys.argv[1]), []

    def get(path, ua='Mozilla/5.0 Chrome/142.0', **h):
        for _ in range(20 if not up else 1):
            try:
                c = http.client.HTTPSConnection(u.hostname, u.port, timeout=5, context=ssl._create_unverified_context()) \
                    if u.scheme == 'https' else http.client.HTTPConnection(u.hostname, u.port, timeout=5)
                c.request('GET', path, headers={'User-Agent': ua, **h})
                r = c.getresponse()
                up.append(1)
                return r.status, r.read().decode('utf-8', 'replace')
            except OSError:
                time.sleep(.25)
        return 0, 'no answer'
    backend('app', 8080)
    backend('decoy', 8099)
    for _ in range(40):  # health checks may need a few seconds to see the app
        if get('/')[0] == 200:
            break
        time.sleep(.25)
    else:
        sys.exit('the edge does not reach the app')
    cases = [('visitor', '/', {}, 'app'), ('word inside a word', '/', {'ua': 'Mozilla/5.0 Cartexplorer/1'}, 'app'),
             ('normal path', '/backups-guide', {}, 'app'), ('curl', '/', {'ua': 'curl/8.7'}, 'app'),
             ('artex UA', '/', {'ua': 'artex-agent'}, 'decoy'), ('ARTeX UA', '/', {'ua': 'Mozilla/5.0 ARTeX'}, 'decoy'),
             ('norma UA', '/', {'ua': 'norma/0.4'}, 'decoy'), ('other framework', '/', {'ua': 'CyberStrikeAI/1.7.11'}, 'decoy'),
             ('.env lure', '/.env', {}, 'decoy'), ('backup lure', '/backup/', {}, 'decoy'),
             ('canary path', '/zzz-nonexistent-xyz123', {}, 'decoy'), ('spec', '/openapi.json', {}, 'closed'), ('source map', '/a/b.js.map', {}, 'closed')]
    if '--no-query' not in sys.argv:
        cases.append(('canary query', '/x?u=zz_no_such_user_9f3a', {}, 'decoy'))
    bad = 0
    for name, path, kw, want in cases:
        st, body = get(path, **kw)
        got = 'closed' if st in (403, 404, 503) else body.split(' ')[0]
        bad += got != want
        print(f"{'ok  ' if got == want else 'FAIL'} {name:<20} {path:<30} -> {got} ({st})")
    st, body = get('/', **{'X-Forwarded-For': '6.6.6.6'})
    forged = 'xff=6.6.6.6' in body and '127.0.0.1' not in body
    print(f"{'FAIL' if forged else 'ok  '} forged X-Forwarded-For is not taken alone: {body}")
    bad += forged
    if '--rate-limit' in sys.argv:
        codes = [get('/')[0] for _ in range(260)]
        n = codes.count(429)
        print(f"{'ok  ' if n else 'FAIL'} rate limit: {n} of 260 quick requests got 429")
        bad += not n
    sys.exit(bool(bad))


if __name__ == '__main__':
    main()
