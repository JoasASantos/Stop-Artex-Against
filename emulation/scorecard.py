#!/usr/bin/env python3
"""scorecard.py - did we notice? Compares the emulator's answer key with the detections.

  python3 emulation/artex_emulator.py --offline out/
  python3 emulation/scorecard.py out/
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'tools'))
import artex_hunt  # noqa: E402
import rotation_hunt  # noqa: E402

SIGNALS = {'baseline': {'canary_value'}, 'harvest': {'ua_branded', 'spec_then_api'}, 'discover': {'wordlist_order', 'error_burst', 'rotation_hunt'},
           'identity': {'jwt_none'}, 'probe': set(), 'upload': {'write_readback'}}


def score(d):
    d = Path(d)
    truth = json.loads((d / 'truth.json').read_text())
    web = (d / 'web.jsonl').read_text().splitlines()
    agent = set(truth['agent_ips'])
    found = artex_hunt.hunt(web, min_level='medium')['findings']
    allf = artex_hunt.hunt(web, min_level='low')['findings']
    sig = {s for f in allf if f['client'] in agent for s in f['signals']}
    camps = rotation_hunt.web(web)
    flux = {x['domain'] for x in rotation_hunt.dns((d / 'dns.jsonl').read_text().splitlines())}
    joined = {i for c in camps for i in c['ips']}
    per_ip = {f['client'] for f in found}
    if agent & joined:
        sig.add('rotation_hunt')
    return dict(phases=[(p['phase'], p['technique'], sorted(sig & SIGNALS[p['phase']])) for p in truth['phases']],
                agent_ips=len(agent), seen_per_ip=len(agent & per_ip), seen_joined=len(agent & joined),
                false_ips=sorted((per_ip | joined) - agent), flux_found=len(flux & set(truth['flux_domains'])),
                flux_total=len(truth['flux_domains']), flux_false=sorted(flux - set(truth['flux_domains'])))


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    r = score(sys.argv[1])
    print(f"{'phase':<10} {'ATT&CK':<10} caught by")
    for p, t, s in r['phases']:
        print(f"{p:<10} {t:<10} {', '.join(s) or 'NOT CAUGHT by the web hunter: needs WAF, IdP or application logs'}")
    print(f"\nagent addresses flagged one by one:   {r['seen_per_ip']} of {r['agent_ips']}")
    print(f"agent addresses joined by rotation:   {r['seen_joined']} of {r['agent_ips']}")
    print(f"ordinary visitors flagged by mistake: {len(r['false_ips'])} {', '.join(r['false_ips'])}")
    print(f"fast-flux names found:                {r['flux_found']} of {r['flux_total']}, {len(r['flux_false'])} by mistake")


if __name__ == '__main__':
    main()
