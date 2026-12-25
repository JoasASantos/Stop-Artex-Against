#!/usr/bin/env python3
"""artex_host_triage.py - find ARTEX installed on a host, or the traces it left.

  sudo python3 tools/artex_host_triage.py                 # live host
  python3 tools/artex_host_triage.py --root /mnt/image    # mounted forensic image

Two cases: (1) someone runs ARTEX inside your network; (2) the host was a target and
kept artifacts. Read-only: kills nothing, deletes nothing, only queries loopback.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.request

NAMES = [  # (regex on the relative path, severity, meaning)
    (r'(^|/)artex-(?:exec-wrap|runner|egress-proxy|mcp-server|adb-relay|adb-broker)$', 'high', 'ARTEX binary'),
    (r'/traffic/_ca/mitmproxy-ca(?:-cert)?\.pem$', 'high', 'CA of the ARTEX recording proxy'),
    (r'/traffic/_index/index\.sqlite$', 'high', 'index of traffic captured by ARTEX'),
    (r'/data/tasks?/\d+/i\d+(/|$)', 'high', 'worker working folder (tasks/<task>/i<intent>)'),
    (r'(^|/)opt/artex(/|$)', 'high', '/opt/artex tree'),
    (r'(^|/)(?:artx5v|zz\d{4,5}(?:probe|_[a-z]+))(/|$)', 'high', 'folder reported in intrusions'),
    (r'(^|/)zz\d{4,5}[_a-z0-9]*\.(?:vbs|ps1|exe|lnk|dll)$', 'high', 'zz<intent> file (SerDia campaign)'),
    (r'(^|/)[^/]*(?<![a-z])(?:artex|artx)(?![a-z])[^/]*$', 'medium', 'name contains artex/artx'),
    (r'(^|/)i\d{3,5}\.(?:aspx?|jspx?|php|ashx|sh|py|ps1)$', 'medium', 'i<number> script: intent counter'),
    (r'/exec-home/.*\.pth$|/exec-home/\.curlrc$', 'medium', 'persistence planted in exec-home (GHSA-9fqx-7xv3-gj58)'),
]
NAMES = [(re.compile(p, re.I), s, w) for p, s, w in NAMES]
PROC = re.compile(r'artex-(?:exec|runner|worker|egress)|__artex-exec-drop|artex-pace|ARTEX_EXEC_|(^|/)artex(\s|$)')
CONTENT = re.compile(rb'ARTX_PERSIST_OK|ARTEX_WRITE_PROBE|ARTEX-PROBE-\d+|### ARTX-AGENT|artex_control_marker')
SKIP = {'proc', 'sys', 'dev', 'node_modules', '.git', 'Volumes'}
SCRIPT = re.compile(r'\.(?:aspx?|jspx?|php|sh|py|ps1|vbs|service|timer|txt)$|(^|/)(?:crontab|authorized_keys)$|/cron')


def walk(root, budget, content=True):
    end, n, out = time.monotonic() + budget, 0, []
    for base, dirs, files in os.walk(root, onerror=lambda e: None):
        dirs[:] = [d for d in dirs if d not in SKIP and not os.path.islink(os.path.join(base, d))]
        for f in files + dirs:
            n += 1
            full = os.path.join(base, f)
            rel = '/' + os.path.relpath(full, root).replace(os.sep, '/')
            for rx, sev, why in NAMES:
                if rx.search(rel):
                    out.append(dict(kind='path', severity=sev, value=rel, why=why))
                    break
            else:
                if content and f in files and SCRIPT.search(rel):
                    try:
                        if os.path.isfile(full) and os.path.getsize(full) <= 1 << 20:
                            with open(full, 'rb') as fh:
                                m = CONTENT.search(fh.read())
                            if m:
                                out.append(dict(kind='content', severity='high', value=rel, why='marker ' + m[0].decode()))
                    except OSError:
                        pass
        if time.monotonic() > end:
            return out, n, False
    return out, n, True


def run(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=8, errors='replace').stdout
    except (OSError, subprocess.TimeoutExpired):
        return ''


def live():
    out = []
    me = str(os.getpid())
    for ln in run('ps', '-axo', 'pid=,user=,command=').splitlines():
        if PROC.search(ln) and 'artex_host_triage' not in ln and ln.split()[0] != me:
            out.append(dict(kind='process', severity='high', value=ln.strip()[:200], why='ARTEX process'))
    for ln in run('docker', 'ps', '-a', '--format', '{{.Names}}\t{{.Image}}\t{{.Status}}').splitlines():
        if re.search(r'artex|antifox', ln, re.I):
            out.append(dict(kind='container', severity='high', value=ln, why='ARTEX container'))
    for port in (8787, 8080):
        try:
            with urllib.request.urlopen(f'http://127.0.0.1:{port}/', timeout=2) as r:
                body = r.read(200000).decode('utf-8', 'replace')
        except Exception:
            continue
        if re.search(r'<title>[^<]*(?:ARTEX|Autonomous Penetration Testing Console|自主渗透测试控制台)', body, re.I):
            out.append(dict(kind='console', severity='high', value=f'127.0.0.1:{port}', why='ARTEX console answering'))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--root', default='/', help='root to scan (default /)')
    ap.add_argument('--seconds', type=int, default=50, help='time limit for the disk scan')
    ap.add_argument('--no-live', action='store_true', help='skip processes, containers and ports')
    ap.add_argument('--json', action='store_true')
    a = ap.parse_args(argv)
    f, n, done = walk(a.root, a.seconds)
    if a.root == '/' and not a.no_live:
        f += live()
    if a.json:
        print(json.dumps(dict(root=a.root, entries=n, complete=done, findings=f), ensure_ascii=False, indent=2))
    else:
        for x in f:
            print(f"[{x['severity'].upper()}] {x['kind']}: {x['value']}  ({x['why']})")
        print(f'{n} entries read, {len(f)} findings' + ('' if done else '; SCAN INCOMPLETE: raise --seconds'))
    return 1 if any(x['severity'] == 'high' for x in f) else 0


if __name__ == '__main__':
    sys.exit(main())
