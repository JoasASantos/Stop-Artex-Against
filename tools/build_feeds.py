#!/usr/bin/env python3
"""build_feeds.py - build feeds from iocs/indicators.csv.

  python3 tools/build_feeds.py            # writes iocs/feeds/
  python3 tools/build_feeds.py --check    # validates the CSV and checks the feeds are current
"""
import csv
import datetime as dt
import ipaddress
import json
import re
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / 'iocs' / 'feeds'
NS = uuid.UUID('6f1f3c3e-0c5e-5c57-9d6a-5a7e0a57a27e')
IP_TTL_DAYS = 90
STIX = {'ipv4': "[ipv4-addr:value = '%s']", 'ipv6': "[ipv6-addr:value = '%s']", 'domain': "[domain-name:value = '%s']",
        'url': "[url:value = '%s']", 'sha256': "[file:hashes.'SHA-256' = '%s']",
        'user_agent': "[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' = '%s']"}


def load():
    with open(ROOT / 'iocs' / 'indicators.csv', newline='', encoding='utf-8') as f:
        return list(csv.DictReader(f))


def validate(rows):
    err, seen = [], set()
    for i, r in enumerate(rows, 2):
        k = (r['type'], r['value'])
        if k in seen:
            err.append(f'line {i}: duplicate {k}')
        seen.add(k)
        if not r['source_url'].startswith('https://') or not r['source']:
            err.append(f'line {i}: no source')
        if r['action'] not in ('block', 'vet-then-block', 'monitor', 'hunt', 'context'):
            err.append(f'line {i}: invalid action')
        try:
            if r['type'] in ('ipv4', 'ipv6') and not ipaddress.ip_address(r['value']).is_global:
                err.append(f'line {i}: IP not routable')
            if r['type'] == 'ipv4_range':
                ipaddress.ip_network(r['value'])
        except ValueError:
            err.append(f'line {i}: invalid IP')
        if r['type'] == 'sha256' and not re.fullmatch(r'[0-9a-f]{64}', r['value']):
            err.append(f'line {i}: invalid sha256')
    return err


def esc(v):
    return v.replace('\\', '\\\\').replace("'", "\\'")


def build(rows):
    files = {}
    for t in ('ipv4', 'ipv4_range', 'ipv6', 'domain', 'url', 'sha256', 'user_agent'):
        for act in ('block', 'vet-then-block', 'monitor', 'hunt'):
            v = [r['value'] for r in rows if r['type'] == t and r['action'] == act]
            if v:
                files[f'{t}.{act}.txt'] = '\n'.join(v) + '\n'
    objs = []
    for r in rows:
        if r['type'] not in STIX or r['action'] == 'context':
            continue
        t0 = dt.datetime.fromisoformat(r['reported'][:10] or '2026-10-01')
        o = {'type': 'indicator', 'spec_version': '2.1', 'id': f"indicator--{uuid.uuid5(NS, r['type'] + r['value'])}",
             'created': t0.strftime('%Y-%m-%dT00:00:00.000Z'), 'modified': t0.strftime('%Y-%m-%dT00:00:00.000Z'),
             'name': f"ARTEX {r['type']}", 'description': r['context'], 'pattern': STIX[r['type']] % esc(r['value']),
             'pattern_type': 'stix', 'valid_from': t0.strftime('%Y-%m-%dT00:00:00Z'),
             'confidence': {'high': 85, 'medium': 50}.get(r['confidence'], 15), 'labels': [r['action']],
             'external_references': [{'source_name': r['source'], 'url': u} for u in r['source_url'].split()]}
        if r['type'] in ('ipv4', 'ipv6'):
            o['valid_until'] = (t0 + dt.timedelta(days=IP_TTL_DAYS)).strftime('%Y-%m-%dT00:00:00Z')
        objs.append(o)
    files['artex.stix.json'] = json.dumps({'type': 'bundle', 'id': f'bundle--{uuid.uuid5(NS, "bundle")}', 'objects': objs},
                                          ensure_ascii=False, indent=1) + '\n'
    return files


def main():
    rows = load()
    err = validate(rows)
    files = build(rows)
    if '--check' in sys.argv:
        err += [f'stale feed: {n}' for n, c in files.items()
                if not (OUT / n).exists() or (OUT / n).read_text(encoding='utf-8') != c]
    if err:
        print('\n'.join(err), file=sys.stderr)
        return 1
    if '--check' not in sys.argv:
        OUT.mkdir(exist_ok=True)
        for n, c in files.items():
            (OUT / n).write_text(c, encoding='utf-8')
    print(f'{len(rows)} indicators, {len(files)} feeds ok')
    return 0


if __name__ == '__main__':
    sys.exit(main())
