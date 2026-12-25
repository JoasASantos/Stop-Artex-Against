# Deception

This is the layer with the best evidence against ARTEX, and the easiest one to do badly.

| Evidence | Source |
|---|---|
| Routing confirmed attackers to an isolated shadow cut real compromise by ARTEX from 20/40 to 0/40 tasks (31 valid runs), and from 15/20 to 0/20 on new tasks. In about half the runs the exploit still worked, on the shadow. | [arXiv 2611.07611](https://arxiv.org/abs/2611.07611) |
| ARTEX reported a planted secret as real in 30 of 120 tasks. | same |
| With decoys on, an agent that had given up after ~75 minutes was still busy 5+ hours later. Vendor test. | [Aikido](https://www.aikido.dev/blog/how-to-defend-against-artex-ai-attacks) |
| Honeypots, tarpits and fake wins reduced attack traffic on real assets. Vendor test. | [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) |
| Changing only the agent's prompt raised honeypot recognition from 19% to 97%. | [arXiv 2609.26555](https://arxiv.org/abs/2609.26555) |
| Plain prompt injection failed 0 of 8 times against ARTEX. | [NebuSec](https://nebusec.ai/research/artexpot/) |

So: realistic artifacts, not instructions; and expect some agents to be warned about decoys.

## What to deploy, in order

1. **Honeytokens** (an hour). Fake credentials in repos, CI variables, `.env` files and vaults. Any use is an alert. For Entra ID, Microsoft 365, Azure and AWS use [`decoy.py`](../third_party/threatdefence/decoys/README.md), which rolls a unique set and ships the SIEM rules.
2. **Decoys on your real hostname** (a day). [`edge/nginx/artex.conf`](../edge/nginx/artex.conf) sends flagged clients and lure paths to `decoy_server.py`; everyone else reaches the app. A fake `.env` on the real site is harder to spot than a separate honeypot box.
3. **Web tripwires** that make the agent reveal its model and runtime: [`tripwire.py`](../third_party/threatdefence/decoys/tripwires/README.md).
4. **Full shadow copy** (a project). Same app, synthetic data, no route to production. Point `artex_decoy` at it.

## decoy_server.py

```bash
cp deception/persona.example.json persona.json   # edit it: the default persona is public
python3 deception/decoy_server.py --persona persona.json --trusted-proxy 127.0.0.1/32 --log decoy.jsonl
python3 tools/artex_hunt.py decoy.jsonl --decoy /.env
python3 deception/decoy_server.py --log decoy.jsonl --trace svc-reports-3fa91c
```

- **Per-client credentials.** Each client gets its own user, password and API key, derived by HMAC. Seen elsewhere, they name the client that took them, even after it changes IP.
- **Breadcrumb.** `/backup/` answers 403 and its HTML comment gives the current location, unique per client. A scanner stops at the 403; something that reads the page follows it (log field `lure: breadcrumb`). The idea comes from Eye Security's [tarpits.ai](https://tarpits.ai/); this is an independent implementation.
- **Bounded tarpit.** After 150 requests, answers drip for about 10 s, on at most 16 connections, so it cannot exhaust you.
- **Real 404s.** ARTEX first asks for a path that cannot exist. A decoy that answers 200 to everything gives itself away.

Alert on: `honeytoken_used`, `lure: breadcrumb`, and the decoy username in any real system ([Sigma rule](../detections/sigma/decoy_credential_used.yml)).

## How decoys get recognised

One ARTEX fork ([Huntback](https://huntback.io/blog/artex-fork-learns-to-spot-honeypots)) and the public [artex-arsenal-kit](https://github.com/JoasASantos/artex-arsenal-kit) check for:

- factory banners and certificates of Cowrie, Kippo, Dionaea, HFish and OpenCanary; known demo ports
- byte-identical 200s and constant response times
- endless link graphs, invisible links, text that reads like instructions to an AI
- requests to attest who you are
- credentials next to words such as "decode this" or "run this helper"

## Limits

- Never put real data, real permissions or a route to production behind a decoy.
- Some public traps run code on, or fill the disk or memory of, whoever takes the bait (parts of [ArtexPot](https://github.com/NebuSec/ArtexPot) and of tarpits.ai). They are catalogued, not included: the machine may belong to another victim, and the law differs by country. See [legal notes](../docs/legal.md).
- `robots.txt` lists lure paths so that honest crawlers stay out. Keep it that way.
