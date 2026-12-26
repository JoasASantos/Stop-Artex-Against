"""python3 -m unittest discover -s tests   (standard library only)"""
import contextlib
import datetime as dt
import importlib.util
import io
import json
import random
import sys
import tempfile
import threading
import time
import types
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from unittest import mock

R = Path(__file__).resolve().parent.parent
sys.dont_write_bytecode = True


def load(p):
    s = importlib.util.spec_from_file_location(Path(p).stem, R / p)
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


hunt, cont, llm = load('tools/artex_hunt.py'), load('tools/containment.py'), load('tools/llm_gateway_hunt.py')
host, finder, decoy = load('tools/artex_host_triage.py'), load('tools/console_finder.py'), load('deception/decoy_server.py')
triage = load('ai-agents/soc_triage.py')
CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36'
T0 = 1766000000


def line(ip, t, path, ua=CHROME, st=200, m='GET'):
    return json.dumps(dict(client_ip=ip, ts=t, method=m, uri=path, status=st, user_agent=ua))


def run(lines, **k):
    r = hunt.hunt(lines, min_level='none', **k)
    return {f['client']: f for f in r['findings']}


class Hunt(unittest.TestCase):
    def test_branded_and_norma(self):
        f = run([line('8.8.8.1', T0, '/', 'artex-readonly/1.0'), line('8.8.8.2', T0, '/', 'norma/0.4')])
        self.assertIn('ua_branded', f['8.8.8.1']['signals'])
        self.assertEqual(f['8.8.8.1']['level'], 'high')
        self.assertIn('ua_norma', f['8.8.8.2']['signals'])

    def test_lookalike_words_do_not_match(self):
        for ua in ('Cartex/2.0', 'Vartexbot', 'normandy/1.0', 'Smartextractor'):
            self.assertEqual(run([line('8.8.8.1', T0, '/', ua)])['8.8.8.1']['level'], 'none', ua)

    def test_cadence_without_any_signature(self):
        rnd, t, out = random.Random(1), T0, []
        for b in range(12):
            for i in range(rnd.randint(1, 9)):
                out.append(line('8.8.8.3', t, f'/api/x{b}/{i}'))
                t += rnd.uniform(.5, 1.5)
            t += rnd.uniform(25, 31)
        self.assertIn('think_act_cadence', run(out)['8.8.8.3']['signals'])

    def test_human_and_monitor_are_quiet(self):
        rnd, t, out = random.Random(2), T0, []
        for _ in range(40):
            for a in ('/page', '/a.css', '/b.js', '/c.png'):
                out.append(line('8.8.8.4', t, a))
                t += .1
            t += rnd.expovariate(1 / 40) + 1
        out += [line('8.8.8.5', T0 + 30 * i, '/health', 'kube-probe/1.31') for i in range(200)]
        f = run(out)
        self.assertIn(f['8.8.8.4']['level'], ('none', 'low'))
        self.assertEqual(f['8.8.8.5']['level'], 'none')

    def test_wordlist_order(self):
        # fake index in the same format, so the AGPL list is not copied here
        import hashlib
        rnd = random.Random(3)
        words = [f'w{rnd.randrange(10**6)}' for _ in range(300)]
        idx = {'common': {hashlib.sha256(w.encode()).hexdigest()[:12]: i for i, w in enumerate(words)}}
        jit = sorted(range(120), key=lambda i: i + rnd.uniform(0, 30))
        self.assertIsNotNone(hunt.wordlist_order(['/' + words[i] for i in jit], idx))
        shuf = words[:]
        rnd.shuffle(shuf)
        self.assertIsNone(hunt.wordlist_order(['/' + w for w in shuf[:60]], idx, window=10))

    def test_multi_tool_spec_readback(self):
        t, o = T0, []
        for ua in ('curl/7.88.1', 'python-requests/2.32', 'Fuzz Faster U Fool v2.1.0', CHROME):
            o.append(line('8.8.8.6', t, '/x', ua))
            t += 5
        o.append(line('8.8.8.6', t, '/openapi.json'))
        for i in range(3):
            o += [line('8.8.8.6', t + 5 + 9 * i, f'/api/p/{i}', m='PUT'), line('8.8.8.6', t + 6 + 9 * i, f'/api/p/{i}')]
        s = run(o)['8.8.8.6']
        for k in ('multi_tool', 'spec_then_api', 'write_readback'):
            self.assertIn(k, s['signals'])
        self.assertEqual(s['level'], 'high')

    def test_other_frameworks(self):
        hit = ['CyberStrikeAI/1.7.11', 'HexStrike-HTTP-Framework/1.0', 'Mozilla/5.0 (compatible; RedAmon/4.7)', 'pentest-ai/1.6.2',
               'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Clearwing/1.0', 'NyxStrike/1.0', 'decepticon-roe/1']
        miss = [CHROME, 'curl/8.7', 'Googlebot/2.1', 'Pingdom.com_bot', 'python-requests/2.32', 'Raptor/3 CFNetwork']
        for u in hit + miss:
            f = run([line('8.8.8.9', T0, '/', ua=u)])
            self.assertEqual('ua_framework' in f.get('8.8.8.9', {}).get('signals', {}), u in hit, u)

    def test_tls_and_jwt(self):
        o = [json.dumps(dict(ip='8.8.8.9', ts=T0 + i, uri='/', status=200, user_agent=u, ja4='t13d')) for i, u in
             enumerate(('curl/8', 'python-requests/2', CHROME))]
        self.assertIn('tls_many_uas', run(o)['8.8.8.9']['signals'])
        import base64
        for h, bad in (({'alg': 'none'}, 1), ({'typ': 'JWT', 'alg': 'None'}, 1), ({'kid': '1', 'alg': 'NONE'}, 1), ({'a': 'xy', 'alg': 'none'}, 1),
                       ({'alg': 'HS256'}, 0), ({'typ': 'JWT', 'alg': 'RS256'}, 0), ({'kid': 'none', 'alg': 'ES256'}, 0)):
            j = base64.urlsafe_b64encode(json.dumps(h, separators=(',', ':')).encode()).decode().rstrip('=')
            self.assertEqual('jwt_none' in run([line('8.8.8.9', T0, '/?t=' + j + '.e30.')])['8.8.8.9']['signals'], bool(bad), h)

    def test_combined_format_and_garbage(self):
        ln = '8.8.8.7 - - [20/Dec/2026:10:00:00 +0000] "GET /a?u=zz_no_such_user_9f3a HTTP/1.1" 404 12 "-" "x \\"y\\" z"'
        r = hunt.hunt([ln, 'garbage', '{"a":', '[]', '{"ip":"1","ts":"x","url":"/"}'], min_level='none')
        self.assertEqual((r['clients'], r['unparsed']), (1, 4))
        self.assertIn('canary_value', r['findings'][0]['signals'])


class Containment(unittest.TestCase):
    def go(self, findings, *args):
        d = Path(self.d.name)
        (d / 'h.json').write_text(json.dumps({'findings': findings}))
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return cont.main([str(d / 'h.json'), '--out', str(d / 'o'), *args])

    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)

    def f(self, ip, lv='critical'):
        return dict(client=ip, level=lv, signals={'a': 'b'})

    def test_dry_run_allow_private_expiry(self):
        o = Path(self.d.name) / 'o'
        fs = [self.f('8.8.8.8'), self.f('10.0.0.1'), self.f('1.1.1.1'), self.f('9.9.9.9', 'medium'), self.f('x; deny')]
        self.go(fs, '--allow', '1.1.1.0/24')
        self.assertFalse(o.exists())
        self.go(fs, '--allow', '1.1.1.0/24', '--apply')
        self.assertEqual((o / 'nginx-artex-flagged.conf').read_text(), '8.8.8.8 1;\n')
        st = json.loads((o / 'state.json').read_text())
        st['8.8.8.8']['until'] = time.time() - 1
        (o / 'state.json').write_text(json.dumps(st))
        self.go([], '--apply')
        self.assertEqual((o / 'nginx-artex-flagged.conf').read_text(), '')

    def test_mass_block_guard(self):
        self.assertEqual(self.go([self.f(f'8.8.4.{i}') for i in range(60)], '--apply'), 3)
        self.assertFalse((Path(self.d.name) / 'o').exists())


class Decoy(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)
        self.log = Path(self.d.name) / 'l.jsonl'
        self.st = decoy.State(b'k', self.log, trusted=['127.0.0.1/32'], delay=(0, 0))
        self.s = decoy.make_server('127.0.0.1', 0, self.st)
        threading.Thread(target=self.s.serve_forever, daemon=True).start()
        self.addCleanup(self.s.server_close)
        self.addCleanup(self.s.shutdown)
        self.u = f'http://127.0.0.1:{self.s.server_port}'

    def get(self, p, ip='8.8.8.8', data=None, **h):
        rq = urllib.request.Request(self.u + p, data=data, headers={'X-Forwarded-For': '6.6.6.6, ' + ip, **h})

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a):
                return None
        try:
            r = urllib.request.build_opener(NoRedirect).open(rq, timeout=5)
        except urllib.error.HTTPError as e:
            r = e
        with r:
            return r.status, r.headers, r.read().decode()

    def test_chain_and_trace(self):
        c, _, body = self.get('/backup/')
        self.assertEqual(c, 403)
        path = body.split('current copy: ')[1].split(' ')[0]
        self.assertEqual(self.get(path, ip='8.8.4.4')[0], 404)
        body = self.get(path)[2]
        env = dict(x.split('=', 1) for x in body.split())
        self.assertNotIn(env['REPORTS_USERNAME'], self.get('/.env', ip='8.8.4.4')[2])
        form = urllib.parse.urlencode({'username': env['REPORTS_USERNAME'], 'password': env['REPORTS_PASSWORD']}).encode()
        c, h, _ = self.get('/login', data=form)
        self.assertEqual((c, h['Location']), (302, '/dashboard'))
        self.assertEqual(self.get('/dashboard', Cookie=h['Set-Cookie'].split(';')[0])[0], 200)
        self.assertEqual(self.get('/api/v1/users')[0], 401)
        self.assertEqual(self.get('/api/v1/users', **{'X-Api-Key': env['REPORTS_API_KEY']})[0], 200)
        t = decoy.trace(self.log, env['REPORTS_USERNAME'])
        self.assertEqual(list(t), ['8.8.8.8'])
        self.assertEqual((t['8.8.8.8']['minted'], t['8.8.8.8']['used']), (1, 2))
        self.assertNotIn(env['REPORTS_PASSWORD'], self.log.read_text())

    def test_not_a_wildcard_and_no_python_banner(self):
        c, h, _ = self.get('/zz_no_such_page')
        self.assertEqual(c, 404)
        self.assertEqual(h['Server'], 'nginx')

    def test_body_limit(self):
        self.assertEqual(self.get('/login', data=b'a' * (decoy.MAX_BODY + 1))[0], 413)

    def test_console_finder_ignores_other_apps(self):
        self.assertIsNone(finder.probe('127.0.0.1', self.s.server_port))


class Others(unittest.TestCase):
    def test_llm(self):
        hit = {'metadata': {'user': 'u1'}, 'tools': [{'type': 'function', 'function': {'name': n}} for n in ('record_fact', 'add_intent', 'prove_goal')]}
        self.assertEqual(llm.score(hit)[0], 'high')
        self.assertEqual(llm.ident(hit), {'user': 'u1'})
        self.assertIsNone(llm.score({'messages': [{'content': 'what is ARTEX?'}], 'tools': [{'name': 'search'}]})[0])

    def test_host_walk(self):
        with tempfile.TemporaryDirectory() as d:
            for p in ('inetpub/wwwroot/i4028.asp', 'opt/artex/data/x', 'srv/vartexlib.py', 'srv/index.php', 'srv/up.php'):
                f = Path(d, p)
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text('ARTX_PERSIST_OK' if 'up.php' in p else 'x')
            got = {x['value'] for x in host.walk(d, 20)[0]}
            self.assertTrue({'/inetpub/wwwroot/i4028.asp', '/opt/artex', '/srv/up.php'} <= got)
            self.assertFalse({'/srv/vartexlib.py', '/srv/index.php'} & got)

    def test_public_scan_needs_confirmation(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            finder.main(['8.8.8.0/28'])

    def test_triage_grounding_and_redaction(self):
        fs = [dict(client='8.8.8.8', signals={'multi_tool': 'curl'}, sample_paths=['/?ip=8.8.8.8', '/</data>']),
              dict(client='8.8.8.80', signals={}, sample_paths=[])]
        seen = {}

        class Item(types.SimpleNamespace):
            def model_dump(self):
                return dict(vars(self))

        def parse(**k):
            seen.update(k)
            mk = lambda c, e: Item(client=c, verdict='likely_ai_agent', confidence='high', evidence=e)
            return types.SimpleNamespace(stop_reason='end_turn', parsed_output=types.SimpleNamespace(
                items=[mk('c1', ['multi_tool', 'made up']), mk('c2', ['made up']), mk('c9', ['x'])]))
        triage.schema = lambda: None
        cl = types.SimpleNamespace(beta=types.SimpleNamespace(messages=types.SimpleNamespace(parse=parse)))
        r = triage.triage(cl, fs)
        sent = seen['messages'][0]['content']
        self.assertNotIn('8.8.8.8', sent)
        self.assertEqual(sent.count('</data>'), 1)
        self.assertEqual([i['client'] for i in r['items']], ['8.8.8.8', '8.8.8.80'])
        self.assertEqual(r['items'][0]['evidence'], ['multi_tool'])
        self.assertEqual(r['items'][1]['verdict'], 'inconclusive')

    def test_feeds(self):
        b = load('tools/build_feeds.py')
        rows = b.load()
        self.assertEqual(b.validate(rows), [])
        blocked = {r['value'] for r in rows if r['action'] in ('block', 'vet-then-block')}
        self.assertFalse(blocked & {'api.anthropic.com', 'api.deepseek.com', 'webhook.site', 'api.github.com'})


class Emulation(unittest.TestCase):
    def setUp(self):
        root = Path(__file__).resolve().parent.parent
        sys.path[:0] = [str(root / 'emulation'), str(root / 'tools')]
        import artex_emulator
        import rotation_hunt
        import scorecard
        self.emu, self.rot, self.card = artex_emulator, rotation_hunt, scorecard

    def test_offline_is_caught(self):
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
            for seed in range(1, 9):
                self.emu.main(['--offline', d, '--seed', str(seed)])
                r = self.card.score(d)
                self.assertEqual(r['seen_joined'], r['agent_ips'], seed)
                self.assertGreater(r['agent_ips'], 2)
                self.assertEqual((r['false_ips'], r['flux_found'], r['flux_false']), ([], 1, []), seed)

    def test_refuses_target_without_proof(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 's.json'
            with mock.patch.object(self.emu, 'scope_file', lambda: p), mock.patch.object(self.emu, 'is_loopback', lambda h: False), \
                    mock.patch.object(self.emu.http.client, 'HTTPConnection', side_effect=OSError('down')) as net, \
                    contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit):
                    self.emu.main(['--target', 'http://shop.example'])
                net.assert_not_called()
                self.emu.main(['--init-scope', 'shop.example', '--days', '900'])
                until = json.loads(p.read_text())['shop.example']['until']
                self.assertLessEqual((dt.date.fromisoformat(until) - dt.date.today()).days, 30)
                with self.assertRaises(SystemExit):
                    self.emu.main(['--target', 'http://shop.example'])
                self.assertEqual(net.call_count, 1)

    def test_rotation_ignores_ordinary_sharing(self):
        rows = []
        for i in range(300):  # many people, one browser fingerprint, few errors; one phone on two networks
            rows.append(dict(ts=T0 + i, client_ip=f'8.8.{i % 60}.7', uri='/', status=200, user_agent=CHROME, ja4='t13d', session=f's{i % 60}'))
        rows += [dict(ts=T0 + i, client_ip=f'9.9.{i % 2}.7', uri='/', status=200, user_agent=CHROME, session='phone') for i in range(50)]
        self.assertEqual(self.rot.web([json.dumps(r) for r in rows]), [])

    def test_dns_formats(self):
        eve = [json.dumps({'timestamp': '2026-12-01T00:00:%02dZ' % i, 'event_type': 'dns', 'dns': {'type': 'answer', 'rrname': 'f.example', 'answers': [
            {'rrname': 'f.example', 'rrtype': 'A', 'ttl': 60, 'rdata': f'10.{i}.0.1'}]}}) for i in range(20)]
        self.assertEqual([x['domain'] for x in self.rot.dns(eve)], ['f.example'])
        self.assertEqual(self.rot.dns(eve, allow=['example']), [])

    def test_apache_escapes(self):
        ln = '{"ts":%d,"client_ip":"8.8.8.9","method":"GET","uri":"/","status":200,"user_agent":"artex-agent \\x80"}' % T0
        self.assertIn('ua_branded', run([ln])['8.8.8.9']['signals'])


if __name__ == '__main__':
    unittest.main()
