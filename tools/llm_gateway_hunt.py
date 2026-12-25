#!/usr/bin/env python3
"""llm_gateway_hunt.py - find ARTEX running on YOUR LLM gateway.

Keys for LiteLLM, One API, New API, Dify and others are stolen to pay for the agent
(AWS, Nov 2026). The request that reaches the gateway carries ARTEX's prompt and tool
names, which operators rarely change.

  python3 tools/llm_gateway_hunt.py requests.jsonl     # one JSON request per line

Prints the line number, the signals and the key's identity; never the prompt.
"""
import argparse
import json
import re
import sys

TOOLS = {'record_fact', 'report_finding', 'insert_assets', 'graph_overview', 'add_intent', 'prove_goal', 'steer_work',
         'search_all_worker_traces', 'save_task_credential', 'list_findings', 'shell_send'}
STRONG = re.compile(r'\[\[ARTEX_DATA nonce=|artex-data-marker-removed|Untrusted data rule \(code-owned\):|/tasks/\d+/i\d+/|artex-exec-wrap')
WEAK = re.compile(r'<<<UNTRUSTED_OUTPUT|\bARTEX\b')
KEYS = ('api_key_alias', 'key_alias', 'user', 'team_id', 'token_name', 'token_id', 'client_ip', 'request_id')


def names(o):
    """Tool names in any format (OpenAI, Anthropic, Responses)."""
    if isinstance(o, dict):
        if isinstance(o.get('name'), str):
            yield o['name'].rsplit('__', 1)[-1]
        for v in o.values():
            yield from names(v)
    elif isinstance(o, list):
        for v in o:
            yield from names(v)


def score(d):
    raw = json.dumps(d, ensure_ascii=False)
    t = sorted(TOOLS & set(names(d)))
    sig = []
    if len(t) >= 3:
        sig.append('tools: ' + ', '.join(t))
    m = STRONG.search(raw)
    if m:
        sig.append('marker: ' + m[0][:40])
    level = 'high' if sig else None
    if not sig and (t and WEAK.search(raw)):
        level, sig = 'medium', [f'{t[0]} + ARTEX text']
    return level, sig


def ident(d):
    out = {}
    for src in (d, d.get('metadata') or {}, d.get('request') or {}):
        if isinstance(src, dict):
            out.update({k: str(src[k])[:80] for k in KEYS if src.get(k)})
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('log')
    a = ap.parse_args(argv)
    hits = bad = 0
    with (sys.stdin if a.log == '-' else open(a.log, encoding='utf-8', errors='replace')) as f:
        for n, ln in enumerate(f, 1):
            if not ln.strip():
                continue
            try:
                d = json.loads(ln)
            except ValueError:
                bad += 1
                continue
            level, sig = score(d) if isinstance(d, dict) else (None, [])
            if level:
                hits += 1
                print(json.dumps(dict(line=n, level=level, signals=sig, identity=ident(d)), ensure_ascii=False))
    print(f'{hits} suspicious requests; {bad} invalid lines', file=sys.stderr)
    return 1 if hits else 0


if __name__ == '__main__':
    sys.exit(main())
