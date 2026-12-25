# What ARTEX is

An open-source, LLM-driven pentest platform: Go backend, embedded Next.js console, PostgreSQL. The operator gives a target and a goal. A planner turns it into short "intents", several workers carry them out with real tools (curl, nmap, ffuf, nuclei, sqlmap, Playwright and whatever they write), and results go into a shared graph that wakes the planner again. Any LLM works, with failover between providers.

It has legitimate users. It has also been used in real intrusions by state and criminal actors, so **finding ARTEX is not attribution**.

## Timeline

| Date (2026) | Event | Source |
|---|---|---|
| 26 Jul | Autumn-27/ARTEX published | [Censys](https://censys.com/blog/artex-agentic-asbestos/) |
| Aug | Earliest malicious use reported | [FBI](https://www.ic3.gov/CSA/2026/261113.pdf) |
| 8 Oct | Original repository withdrawn; forks continue | Censys |
| 10-16 Oct | Storm-0940 sprays accounts, then abuses the ConnectWise Cloud Backup app: sign-ins attempted on 2,250+ tenants | [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) |
| 29 Oct | VAPOR PANDA campaign: 200+ organisations (later updated to about 290) | [CrowdStrike](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/) |
| 6 Nov | Storm-3358 uses it against finance | [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/06/artex-abuse-expands-as-cybercriminals-target-financial-sector/) |
| 13 Nov | FBI FLASH; AWS and Cloudflare reports | [FBI](https://www.ic3.gov/CSA/2026/261113.pdf), [AWS](https://aws.amazon.com/blogs/security/amazon-threat-intelligence-observes-threat-actors-running-cybercrime-campaigns-with-artex-ai-agents/), [Cloudflare](https://blog.cloudflare.com/adapting-to-ai-penetration-testing-orchestrators/) |
| Nov | ThreatBook claims ownership and sells "ARTEX Pro" | [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) |
| 1 Dec | GHSA-9fqx-7xv3-gj58: a hostile target could run code in the agent; fixed in 0.7.1 | [Endor Labs](https://www.endorlabs.com/learn/aartex-ai-pentest-agent-prompt-injection-rce-ghsa-9fqx-7xv3-gj58) |
| 5 Dec | FBI public service announcement | [FBI](https://www.ic3.gov/PSA/2026/PSA261205) |

**Reported actors:** Storm-0940, Storm-3358, VAPOR PANDA, Onyx Sleet, Pearl Sleet, Crystal Typhoon, Salt Typhoon, and unattributed criminals.

**Where sources disagree.** Exposed consoles: 1,465 (Censys, 4 Nov, about 650 of them in two identical hosting blocks) to 1,608 live (Check Point); counting methods differ. Release date: most say July; Exaforce says October.

## Forks

`BaaRai/ARTEX` is the maintained English fork this repository was checked against (v0.7.2). Others seen: AntiFox, artex-c, ARTEX-Ultra, ARTEX-Reno, BaiZe, reArtex, artex-harness. Forks change names, User-Agents and defaults, so fingerprints from one may miss another.
