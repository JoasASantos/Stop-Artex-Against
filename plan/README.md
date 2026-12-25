# Company plan against agentic attacks

A complete plan for any company, from a five-person shop to a bank. It covers ARTEX and every other [Agentic Offensive Framework](../docs/frameworks.md).

**Be honest with your board:** nobody can promise the attack will not come. What you can do is close the cheap ways in, make the rest slow and noisy, and be able to cut access in minutes. That is what this plan buys.

| Part | For |
|---|---|
| This page | Leadership and security: what to do, in which order, who owns it, how to measure |
| [By business type](by-business.md) | What changes for your sector |
| [Robust architecture](architecture.md) | Target design and how each attack step dies in it |
| [IOC playbook](ioc-playbook.md) | Which indicators to load where, and how to hunt |
| [Tabletop exercise](tabletop.md) | A 60-minute rehearsal |

Want it tailored? Paste [PROMPT.md](../PROMPT.md) into your AI and tell it your business type.

## 1. Pick your level by size and exposure

| Level | Typical company | Goal | People |
|---|---|---|---|
| **Essential** | Small, no security team | Close the common ways in; someone answers the alert | Owner + IT provider |
| **Standard** | Mid-size, some IT staff | Detect in minutes, contain within the hour | 1 to 5 people + managed detection |
| **Advanced** | Large, regulated or critical | Contain automatically, deceive, test continuously | SOC, engineering, red team |

Move up a level if you hold money, health data or access to other companies' systems, whatever your size.

## 2. The plan

### Phase 0: this week (all levels)
| Action | Stops or slows | Owner |
|---|---|---|
| List everything reachable from the internet, including forgotten and vendor systems | Entry through what you forgot | IT |
| Take admin panels, databases, remote desktop and AI gateways off the internet | Direct entry | IT |
| Patch what stays exposed; retire what cannot be patched | Known flaws | IT |
| Phishing-resistant MFA for admins; MFA for everyone | Password spraying | Identity |
| Remove dormant accounts, old vendor access and unused app consents | Trusted-party abuse | Identity |
| Backups offline or immutable, with a restore actually tested | Destruction, extortion | IT |
| Name who may shut a system down at 3 a.m., in writing | Slow response | Leadership |
| Run the [IOC hunt](ioc-playbook.md), from 1 August 2026 | Undetected intrusion | IT or provider |

### Phase 1: 30 days (all levels)
| Action | Level | Reference |
|---|---|---|
| EDR in blocking mode on every endpoint **and server**, with 24x7 monitoring (your own or managed) | All | |
| WAF in blocking mode; origin accepts only the WAF; no User-Agent exemptions | All | [edge/](../edge) |
| Outbound traffic from servers denied by default | Standard | [architecture](architecture.md) |
| Secrets out of code, wikis and shares; oldest secrets rotated | All | [hardening](../docs/hardening.md) |
| Honeytokens in repos, shares, CI and vaults | All | [deception/](../deception) |
| Logs centralised, 90 days or more: identity, web, cloud, EDR, DNS | Standard | |
| Alerts: new app credential, role assigned, web process starts a shell, script in the web root | Standard | [detections/](../detections) |

### Phase 2: 90 days
| Action | Level |
|---|---|
| Admin access just in time, from dedicated workstations | Standard |
| Network split into zones; management plane isolated | Standard |
| CI/CD with short-lived credentials, protected branches, restricted triggers | Standard |
| Automatic containment with expiry, allowlist and a cap per run | Standard |
| Behavioural hunting (`artex_hunt.py`, ThreatDefence behaviour rules) on a schedule | Standard |
| Decoys on the real hostname for flagged traffic | Advanced |
| [Tabletop](tabletop.md) with leadership, legal and communications | All |

### Phase 3: 6 to 12 months
| Action | Level |
|---|---|
| Continuous testing of your own estate, AI-assisted, with scope enforced outside the model | Advanced |
| Shadow copy of the most critical application | Advanced |
| Security terms in vendor contracts: MFA, notice of an incident within a fixed time, least privilege, right to cut access | Standard |
| Full drill: revoke every session, token and key at once, then rebuild one critical system from scratch | Standard |
| Inventory and limits for your own AI agents | Standard |

## 3. Who owns what

| Role | Decides | Does |
|---|---|---|
| CEO, board | Risk appetite, budget, authority to shut down | Receives the metrics below monthly |
| CISO or IT lead | Priorities, containment | Owns this plan |
| Engineering | What ships | Fixes, secrets, CI/CD, schemas |
| Identity and infrastructure | Access | MFA, segmentation, egress, backups |
| SOC or provider | Alert severity | Hunts, contains within agreed limits |
| Legal and privacy | Notification, deception approval | Contracts, regulator contact |
| Communications | What is said outside | Prepared statements |
| Procurement | Vendor access | Contract terms, yearly review |

In a small company one person wears several hats. Write down which.

## 4. Measure it

Targets are suggestions from this repository, not an industry standard. Start from your real numbers.

| Metric | Essential | Standard | Advanced |
|---|---|---|---|
| Critical flaw on an exposed system, time to fix | 7 days | 72 h | 24 h |
| High-confidence alert, time to a person or automation acting | 4 h | 30 min | 5 min |
| Time to revoke **all** access of one identity | 1 day | 1 h | 10 min |
| Age of the oldest live secret | 1 year | 90 days | 30 days, mostly short-lived |
| Exposed assets with an owner | 100% | 100% | 100% |
| Servers with blocking EDR | 100% exposed | 100% | 100% |
| Honeytoken test: did the alert arrive? | Quarterly | Monthly | Weekly |
| Restore test | Twice a year | Quarterly | Monthly |

## 5. If the budget is close to zero

These cost mostly time, and break the most attack paths:

1. MFA for everyone.
2. Nothing administrative on the internet.
3. Automatic updates.
4. One offline backup, tested.
5. Fake credentials that alert when used.
6. A phone number to call, printed on paper.
