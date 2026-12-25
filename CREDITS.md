# Credits

This repository stands on work other people published. Thank you. If your work is here without proper credit, or you want something changed, open an issue.

## Code and data included or adapted

| Who | What we use | Licence |
|---|---|---|
| **ThreatDefence** and contributors: [agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) | Detection rules, WAF rules, cloud decoys and tripwires in `third_party/threatdefence/`, unmodified; many rows of `iocs/indicators.csv`; framework User-Agents used in `artex_hunt.py` and `edge/` | MIT |
| **BaaRai** and contributors: [ARTEX](https://github.com/BaaRai/ARTEX), from the original by **Autumn-27** | Source code read to derive fingerprints; hashed wordlist order. No code included | AGPL-3.0 |

## Ideas we built on

| Who | Idea |
|---|---|
| **Eye Security**: [tarpits.ai](https://tarpits.ai/) and [case report](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) | The 403 that names the current copy; label guesses as guesses; spoofed client-IP and User-Agent exemption lessons |
| **Aikido**: [how to defend against ARTEX](https://www.aikido.dev/blog/how-to-defend-against-artex-ai-attacks) | Decoys served by the real app to flagged traffic; agreeing the first response in advance |
| **Huntback**: [a fork that spots honeypots](https://huntback.io/blog/artex-fork-learns-to-spot-honeypots) | How decoys get recognised |
| **NebuSec**: [ArtexPot](https://nebusec.ai/research/artexpot/) | Evidence that plain prompt injection fails |

## Research papers

| Paper | Authors |
|---|---|
| [A Gingerbread House for LLM Agents: Source-Planned Honeypots That Lure Autonomous Attackers into an Isolated Shadow](https://arxiv.org/abs/2611.07611) | Seungdeok Roh, Seokjun Ryu, Sohee Park, Daeseon Choi |
| [Rouxii: Exploiting Honeypots with Deception-Aware AI Pentesters](https://arxiv.org/abs/2609.26555) | Arthur Cordeiro, Alberto Maria Mongardini, Emmanouil Vasilomanolakis |
| [AgentTrap: Stateful Feedback Deception against Autonomous Penetration Testing Agents](https://arxiv.org/abs/2610.02869) | Yuelin Wang, Jiongchi Yu, Yanbang Sun |
| [Say Shibboleth: Fingerprinting the LLMs and Harnesses Behind Agentic Attacks](https://arxiv.org/abs/2611.12386) | Dario Pasquini, Reworr, Giuseppe Ateniese, Manish Bhatt, Sergej Epp |
| [Hacking Back the AI-Hacker: Prompt Injection as a Defense Against LLM-driven Cyberattacks](https://arxiv.org/abs/2410.20911) | Dario Pasquini, Evgenios M. Kornaropoulos, Giuseppe Ateniese |
| [Cyber Security in the Age of Attack Agents: A Timeline and Analysis of Agentic Offensive Frameworks, 2024 to 2026](https://arxiv.org/abs/2612.11607) | Xavier Bellekens |

## Threat intelligence and incident reports

[FBI / IC3](https://www.ic3.gov/CSA/2026/261113.pdf) · [CERT-EU](https://cert.europa.eu/blog/from-penetration-testing-to-cyber-threat-beware-of-artex) · [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) · [Google Threat Intelligence and Mandiant](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) · [CrowdStrike](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/) · [Palo Alto Networks Unit 42](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-10-30-activity-using-ARTEX-agentic-AI.txt) · [Amazon Threat Intelligence](https://aws.amazon.com/blogs/security/amazon-threat-intelligence-observes-threat-actors-running-cybercrime-campaigns-with-artex-ai-agents/) · [Cloudflare](https://blog.cloudflare.com/adapting-to-ai-penetration-testing-orchestrators/) · [S-RM](https://www.s-rminform.com/latest-thinking/artex-in-the-wild-lessons-from-responding-to-agentic-ai-attacks) · [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex) · [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/) · [Check Point Research](https://research.checkpoint.com/2026/hacking-on-autopilot-inside-artex-cybercrime-campaigns/) · [F5 Labs](https://www.f5.com/labs/articles/the-artex-framework) · [Censys](https://censys.com/blog/artex-agentic-asbestos/) · [Exaforce](https://www.exaforce.com/blogs/inside-artex-technical-teardown) · [Endor Labs](https://www.endorlabs.com/learn/aartex-ai-pentest-agent-prompt-injection-rce-ghsa-9fqx-7xv3-gj58)

## Community repositories

Catalogued and linked, not copied: [BLuef0x27/artex-detection-kit](https://github.com/BLuef0x27/artex-detection-kit) · [etawiah/artex-detections](https://github.com/etawiah/artex-detections) · [theori-io/aipt-detections](https://github.com/theori-io/aipt-detections) · [Defensive-Networks/ARTEX_IOC_FEED](https://github.com/Defensive-Networks/ARTEX_IOC_FEED) · [CipherCortex/artex-iocs](https://github.com/CipherCortex/artex-iocs) · [ghadeb/artex-detection-rules](https://github.com/ghadeb/artex-detection-rules) · [dale-sapalonah/artex-threat-intel](https://github.com/dale-sapalonah/artex-threat-intel) · [ShanHolo/artex-detection-engineering](https://github.com/ShanHolo/artex-detection-engineering) · [pjcampbe11/ARTEX-Detection-Playbook](https://github.com/pjcampbe11/ARTEX-Detection-Playbook) · [socfortress/Wazuh-Rules](https://github.com/socfortress/Wazuh-Rules) · [NebuSec/ArtexPot](https://github.com/NebuSec/ArtexPot) · [pasquini-dario/project_mantis](https://github.com/pasquini-dario/project_mantis) · [JoasASantos/artex-arsenal-kit](https://github.com/JoasASantos/artex-arsenal-kit)

Licences and notes for each: [docs/catalogue.md](docs/catalogue.md).

Being credited here does not mean endorsing this repository.

## Maintainer

[Joas A Santos](https://github.com/JoasASantos). Built with the help of Claude Code.
