# Beyond ARTEX: Agentic Offensive Frameworks

An **Agentic Offensive Framework** gives a goal to an LLM, which picks actions, runs real tools, reads the output and repeats. They differ in packaging, not in what reaches your logs.

| Framework | What stands out | Rules |
|---|---|---|
| ARTEX and forks | Planner with parallel workers, shared graph | [artex](../third_party/threatdefence/frameworks/artex) |
| Cairn | Hands the work to coding agents inside Kali containers, with approval prompts off for most of them | [cairn](../third_party/threatdefence/frameworks/cairn) |
| CyberStrikeAI | Full operator console: builds implants, runs C2 listeners, manages web shells | [cyberstrikeai](../third_party/threatdefence/frameworks/cyberstrikeai) |
| PentAGI | Specialist agents, plus a "reflector" that answers in the user's voice when one hesitates | [pentagi](../third_party/threatdefence/frameworks/pentagi) |
| HexStrike | No model of its own: about 150 tools offered over MCP to any AI assistant | [hexstrike](../third_party/threatdefence/frameworks/hexstrike) |
| Strix | Teams of agents in a sandbox, traffic proxied through Caido | [strix](../third_party/threatdefence/frameworks/strix) |
| Everything else | 80+ folders in total, from research code to commercial tools | [all](../third_party/threatdefence/frameworks) |

Descriptions come from [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex) and [ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections). A framework being listed does not mean it was abused: many are legitimate or academic tools.

## What works against any of them

| Layer | Any framework | Built from ARTEX |
|---|---|---|
| [PROMPT.md](../PROMPT.md), [hardening](hardening.md), [incident response](incident-response.md) | Yes | Examples and speeds |
| Decoys, honeytokens, shadow routing | Yes | |
| `artex_hunt.py` | `think_act_cadence`, `multi_tool`, `tls_many_uas`, `spec_then_api`, `write_readback`, `jwt_none`, `decoy_hit`, `error_burst`; `ua_framework` for tools that announce themselves | `ua_branded`, `canary_value`, `wordlist_order` |
| `containment.py`, `soc_triage.py` | Yes | |
| [Behaviour rules](../third_party/threatdefence/behaviors) | Yes | |
| `artex_host_triage.py`, `llm_gateway_hunt.py`, `console_finder.py`, `iocs/` | No | Yes: use the framework folders above for others |

The behavioural signals were designed from ARTEX's code and from reports about several frameworks. They were tested on synthetic traffic, **not** against each framework listed.

## A new framework appears. What now?

1. Do not wait for its signature. Check that the behavioural rules and decoys above are live.
2. If the code is public, read it for: default User-Agents, file and folder names, wordlists, console title, ports, tool names sent to the LLM, and phrases in its prompts.
3. Split what you find into *changes with one line* and *changes only with a redesign*. Alert on both, rely on the second.
4. Send it upstream to ThreatDefence and open an issue here.
