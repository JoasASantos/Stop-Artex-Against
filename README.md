# Stop Artex Against

Open defences against **Agentic Offensive Frameworks**: an audit prompt, detection, edge configuration, decoys, containment, indicators and response guides.

> **This is not only about ARTEX.** It is about any system that hands an intrusion to AI agents: ARTEX and its forks, Cairn, PentAGI, CyberStrikeAI, HexStrike, Strix, and the next one. We defend against a way of attacking, not a name. **Read the [Manifesto](MANIFESTO.md).**

ARTEX is the reference case: state and criminal actors have used it in real intrusions since August 2026, and it is the best documented. These frameworks invent no new techniques; they try the old ones in parallel, adapt within minutes and do not get tired. No single layer stops them, so this repository works in layers. What covers every framework and what is ARTEX-specific is spelled out in [docs/frameworks.md](docs/frameworks.md).

## Start here

**Paste [PROMPT.md](PROMPT.md) into your AI.** It audits your environment in 10 layers, read-only, and returns a plan with ready-to-use configuration.

| You have | Do this |
|---|---|
| A company to protect | [Company plan](plan/README.md), with a guide for [15 business types](plan/by-business.md) |
| 5 minutes | `python3 tools/artex_hunt.py /var/log/nginx/access.log` |
| A suspicious host | `sudo python3 tools/artex_host_triage.py` |
| nginx, Apache, HAProxy, Caddy, lighttpd, Traefik, IIS, ModSecurity | [`edge/`](edge/README.md) |
| A team to train | [Adversary emulation](emulation/README.md): replay the behaviour, safely |
| One attacker behind many IPs, or fast flux | `python3 tools/rotation_hunt.py web access.jsonl` ([guide](docs/network-rotation.md)) |
| Cloudflare, AWS WAF, Azure WAF | [`third_party/threatdefence/waf`](third_party/threatdefence/waf) |
| Sentinel, Defender, Splunk, Elastic, Zeek, Suricata | [`third_party/threatdefence`](third_party/threatdefence) and [`detections/`](detections) |
| An LLM gateway | `python3 tools/llm_gateway_hunt.py requests.jsonl` |
| Time to set traps | [`deception/`](deception) |
| An incident right now | [docs/incident-response.md](docs/incident-response.md) |

Tools need only Python 3.9+; `soc_triage.py` also needs the Anthropic SDK.

## See it working

The [emulator](emulation/README.md) replays an ARTEX-like agent without exploiting anything. When blocked, it pauses and returns from a new address. The scorecard shows which phases your detections caught, and which they missed:

![Emulator and scorecard](docs/img/emulation-scorecard.png)

Looking at one address at a time misses half of the agent. Joining addresses finds all of it:

![Rotation and fast flux](docs/img/rotation-hunt.png)

## How the layers fit

```
 request ──> edge ──────────────> application
              │  signature, lure path
              │  or flagged client
              └───────────────> decoy / shadow ──> log ──┐
 web logs ────> artex_hunt ──> soc_triage (opinion)      │
                    │  <─────────────────────────────────┘
                    └──> containment (expires, allowlist, cap) ──> edge
```

## Contents

| Folder | What |
|---|---|
| [`MANIFESTO.md`](MANIFESTO.md) | What we stand for |
| [`PROMPT.md`](PROMPT.md) | Audit prompt for any AI |
| [`plan/`](plan/README.md) | Company plan: phases, owners, metrics, sectors, architecture, IOC playbook, tabletop |
| [`tools/`](tools) | Log hunter, host triage, console finder, LLM gateway hunter, containment, feeds |
| [`emulation/`](emulation/README.md) | ARTEX-like agent, lab target, Windows and Linux endpoint scripts, scorecard |
| [`edge/`](edge/README.md) | Decoy routing for seven web servers, ModSecurity/Coraza |
| [`detections/`](detections) | Sigma, Suricata and YARA that add to ThreatDefence's |
| [`deception/`](deception) | Decoy app with per-client credentials, and how to avoid being spotted |
| [`ai-agents/`](ai-agents) | SOC triage and four agent roles |
| [`iocs/`](iocs) | 412 sourced indicators, each with an action |
| [`third_party/`](third_party/threatdefence) | ThreatDefence rules for ARTEX and 80+ other framework folders |
| [`docs/`](docs) | [Overview](docs/overview.md) · [Other frameworks](docs/frameworks.md) · [Modus operandi](docs/modus-operandi.md) · [Fingerprints](docs/fingerprints.md) · [IP rotation and fast flux](docs/network-rotation.md) · [Hardening](docs/hardening.md) · [Incident response](docs/incident-response.md) · [Legal](docs/legal.md) · [Catalogue](docs/catalogue.md) |

## What was tested

| Piece | How | Not covered |
|---|---|---|
| Python tools | Unit tests; ARTEX's own `harvest_static.py` against the decoy; its real wordlist replayed out of order | Traffic from a real ARTEX intrusion |
| `artex_hunt.py` thresholds | Synthetic benign and hostile traffic | False-positive rate on your logs: measure it first |
| YARA | Real binaries built from v0.7.2; clean on `go`, `nuclei`, `ls` | Other forks and builds |
| ModSecurity | 14 requests through the Coraza engine | ModSecurity itself |
| Sigma | Converted to Splunk with pySigma | Run in a SIEM |
| nginx, Apache, HAProxy, Caddy, lighttpd, Traefik | Real servers in CI: where 14 or more kinds of request end up | Production load. IIS was not run |
| Suricata | Rules loaded by the real program in CI | Live traffic |
| Emulator | Offline and live against the lab; Windows script run and cleaned up in CI | Comparison with a real ARTEX run |
| `rotation_hunt.py` | Emulated agent among ordinary traffic, 8 random seeds | False positives on your logs |
| `soc_triage.py` | Real SDK with a fake HTTP server | Quality of real answers |
| ThreatDefence content | Sigma conversion, Suricata parsing, YARA compile | The rest; see their tests |

Start everything in monitor mode.

## Rules of the house

Defensive use, on systems you own or are authorised to protect. Nothing here attacks back: see [legal notes](docs/legal.md). ARTEX has legitimate users, and finding it does not tell you who is behind it.

Contributions: every indicator needs a public source and an action; every rule needs a case that fires and a similar one that does not.

## Credits

Built on the published work of ThreatDefence, Eye Security, Aikido, Microsoft, Google, CrowdStrike, Unit 42, the FBI, academic researchers and many community repositories. Everyone is named, with authors and links, in **[CREDITS.md](CREDITS.md)**.

## Licence

MIT. Third-party content keeps its own licence: see [NOTICE](NOTICE). Not affiliated with ARTEX or any vendor named here.
