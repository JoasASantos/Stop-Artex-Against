# Modus operandi

Compiled from incident reports. No single intrusion showed all of it.

| Stage | What it does | ATT&CK | What to look at |
|---|---|---|---|
| Learn "not found" | Requests a path, user or S3 key that cannot exist | T1595.003 | Canary values, `zzz-nonexistent-*` |
| Map | ffuf; JS bundles, source maps, `/openapi.json`, `/docs`, `runtime-config.json` | T1594, T1595 | Pages without assets; spec, then exactly the routes in it |
| Identity | Nonexistent user, then a real one; spraying; reset/OTP; self-registration; unregistered `redirect_uri`; `alg:none` | T1110.003, T1078 | Identity logs, service-principal sign-ins |
| Enter | Known flaws, uploads, panels, leaked keys, CI tokens, trusted third-party apps | T1190, T1199 | Upload extension fuzzing; new source for a machine account |
| Hold | Web shells with incrementing names, extra app credentials, backdoor admins, CI runners, GitOps commits | T1505.003, T1098.001 | `i<number>.asp`, `zz<number>`, `artx*`; new runners |
| Escalate | Metadata through SSRF/XXE, Kerberoasting, DCSync, LAPS, RBCD, self-assigned Global Administrator | T1552.005, T1558.003, T1003.006, T1098.003 | Domain controller and Entra audit logs |
| Move | SSH/WinRM with captured credentials; Chisel, SoftEther, reGeorg | T1021, T1090 | One account on many hosts within minutes |
| Take | Database dumps, cloud storage, key vaults, `webhook.site` | T1213.006, T1530, T1567 | Server egress; bulk reads |
| Pay for itself | Steals LLM keys from gateways | T1552 | Gateway spend and tool names |

## How fast

- GitHub secret to key vault data: **5 minutes** ([Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/))
- New approach after a WAF rule or rate limit: **about 3 minutes** ([Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/))
- Pivot after an IP block: **within 10 minutes**, to Tor and 50+ addresses ([S-RM](https://www.s-rminform.com/latest-thinking/artex-in-the-wild-lessons-from-responding-to-agentic-ai-attacks))
- First targeting to privileged cloud access: **under 3 hours** (Microsoft)
- Web server to central management: **4 hours** (S-RM)

## Lessons from responders

- **It keeps every foothold.** Finding the way in is not enough; find all of them (Eye).
- **It returns.** One victim was re-entered three times; in another case the agents went for the MSP to get back in (S-RM).
- **It forges what you trust.** A rate limiter fell to a forged client-IP header. A WAF exemption for a payment provider's User-Agent became the key to internal tools (Eye).
- **It is loud.** Where there was visibility it was seen at once. The gap was response time (Eye).
