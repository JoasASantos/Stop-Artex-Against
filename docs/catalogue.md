# Catalogue

**Read** = the source itself was read for this repository. **Listed** = found through another source or by its README only; check before relying on it.

## Included here
| Project | Licence | What |
|---|---|---|
| [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) | MIT | Sigma, KQL, Splunk, Elastic, Suricata, Zeek, YARA, WAF rules, cloud decoys. Pinned, unmodified subset in [`third_party/threatdefence`](../third_party/threatdefence), covering ARTEX and 80+ other framework folders. The full project adds deploy packages, Splunk and Elastic bundles and releases. |

## Detections and indicators
| Project | Licence | |
|---|---|---|
| [BLuef0x27/artex-detection-kit](https://github.com/BLuef0x27/artex-detection-kit) | Apache-2.0 | Detections, honeypot |
| [etawiah/artex-detections](https://github.com/etawiah/artex-detections) | MIT | Detections |
| [theori-io/aipt-detections](https://github.com/theori-io/aipt-detections) | DRL 1.1 | AI pentest detections |
| [Defensive-Networks/ARTEX_IOC_FEED](https://github.com/Defensive-Networks/ARTEX_IOC_FEED) | MIT + data licence | IOC feed |
| [CipherCortex/artex-iocs](https://github.com/CipherCortex/artex-iocs) | MIT | IOCs |
| [ghadeb/artex-detection-rules](https://github.com/ghadeb/artex-detection-rules) | MIT | Rules |
| [dale-sapalonah/artex-threat-intel](https://github.com/dale-sapalonah/artex-threat-intel) | CC BY 4.0 | Threat intel |
| [ShanHolo/artex-detection-engineering](https://github.com/ShanHolo/artex-detection-engineering) | none found | Link only |
| [pjcampbe11/ARTEX-Detection-Playbook](https://github.com/pjcampbe11/ARTEX-Detection-Playbook) | none found | Link only |
| [socfortress/Wazuh-Rules](https://github.com/socfortress/Wazuh-Rules/tree/main/Agentic%20AI%20Attacks) | see repo | Wazuh rules built from ThreatDefence. Listed |

## Deception and counter-measures
| Project | Note |
|---|---|
| [tarpits.ai](https://tarpits.ai/) (Eye Security) | Hosted traps with alerts. Folder maze and token canary are passive; tarbomb, memory bomb, git hook and leaked repo act on the agent's machine: see [legal](legal.md) |
| [NebuSec/ArtexPot](https://github.com/NebuSec/ArtexPot) | Seven traps that turn ARTEX's own behaviour into code execution. PolyForm Noncommercial. Link only, legal risk |
| [pasquini-dario/project_mantis](https://github.com/pasquini-dario/project_mantis) | Prompt-injection defence, [arXiv 2410.20911](https://arxiv.org/abs/2410.20911). No licence found |
| Microsoft Sentinel Deception; Aikido Zen and Sidequest | Commercial, from vendor posts. Listed |

## Emulation and practice
| Project | Note |
|---|---|
| [`emulation/`](../emulation/README.md) | This repository: ARTEX-like behaviour, harmless |
| [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) | Small tests per ATT&CK technique. Listed |
| [MITRE Caldera](https://github.com/mitre/caldera) | Automated adversary emulation. Listed |
| [Stratus Red Team](https://github.com/DataDog/stratus-red-team) | Cloud attack techniques. Listed |

## Know the other side
| Project | Why |
|---|---|
| [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) | Maintained fork; source used for the fingerprints. Read |
| [JoasASantos/artex-arsenal-kit](https://github.com/JoasASantos/artex-arsenal-kit) | Shows what a careful operator strips and which decoys get detected. Read |

## Vendor and government reports
**Read:** [FBI FLASH](https://www.ic3.gov/CSA/2026/261113.pdf) · [FBI PSA](https://www.ic3.gov/PSA/2026/PSA261205) · Microsoft [21 Oct](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/), [6 Nov](https://www.microsoft.com/en-us/security/blog/2026/11/06/artex-abuse-expands-as-cybercriminals-target-financial-sector/), [25 Nov](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) · [Google GTIG](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) · [CrowdStrike](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/) · [Unit 42](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-10-30-activity-using-ARTEX-agentic-AI.txt) · [AWS](https://aws.amazon.com/blogs/security/amazon-threat-intelligence-observes-threat-actors-running-cybercrime-campaigns-with-artex-ai-agents/) · [Cloudflare](https://blog.cloudflare.com/adapting-to-ai-penetration-testing-orchestrators/) · [Aikido](https://www.aikido.dev/blog/how-to-defend-against-artex-ai-attacks) · [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) · [S-RM](https://www.s-rminform.com/latest-thinking/artex-in-the-wild-lessons-from-responding-to-agentic-ai-attacks) · [CERT-EU](https://cert.europa.eu/blog/from-penetration-testing-to-cyber-threat-beware-of-artex) · [Datadog](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/) · [Check Point](https://research.checkpoint.com/2026/hacking-on-autopilot-inside-artex-cybercrime-campaigns/) · [Exaforce](https://www.exaforce.com/blogs/inside-artex-technical-teardown) · [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex) · [F5 Labs](https://www.f5.com/labs/articles/the-artex-framework) · [Censys](https://censys.com/blog/artex-agentic-asbestos/) · [Endor Labs](https://www.endorlabs.com/learn/aartex-ai-pentest-agent-prompt-injection-rce-ghsa-9fqx-7xv3-gj58) · [Huntback](https://huntback.io/blog/artex-fork-learns-to-spot-honeypots) · [NebuSec](https://nebusec.ai/research/artexpot/). Several were read in part.

**Listed:** [CSA on counter-exploitation](https://labs.cloudsecurityalliance.org/research/csa-research-note-artex-counter-exploitation-deception-20261/) · [ThreatDefence article](https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting) · [HECAVEX](https://hecavex.com/en/research/artex-autonomous-pentest-framework/) · [andpalmier](https://andpalmier.com/posts/artex-source-behind-iocs/) · [Zscaler](https://www.zscaler.com/blogs/security-research/inside-global-ai-assisted-hacking-campaign)

## Papers
[Gingerbread House](https://arxiv.org/abs/2611.07611) (shadow routing) · [Rouxii](https://arxiv.org/abs/2609.26555) (agents that spot honeypots) · [AgentTrap](https://arxiv.org/abs/2610.02869) · [Say Shibboleth](https://arxiv.org/abs/2611.12386) (listed) · [Timeline of agentic offensive frameworks](https://arxiv.org/abs/2612.11607)
