# Hardening checklist

Ordered by what breaks the most attack paths per hour of work. To have an AI check it against your environment, use [PROMPT.md](../PROMPT.md).

## Today
- [ ] Admin panels, Kudu/SCM, databases and LLM gateways off the internet (VPN/ZTNA).
- [ ] No WAF or rate-limit exemption based on User-Agent alone.
- [ ] Client-IP header accepted only from your own proxy or CDN; origin reachable only through it.
- [ ] Source maps, OpenAPI and `/docs` out of production.
- [ ] Hunt: `artex_hunt.py` on web logs and the [ThreatDefence hunting order](../third_party/threatdefence/frameworks/artex/hunting-order.md), from 1 August 2026.
- [ ] Decide who may isolate a system or revoke a key at 3 a.m., without a meeting.

## 7 days
- [ ] Alerts: credential added to an app, role assigned, consent granted, web process starting a shell, script written to the web root.
- [ ] Honeytokens in repos, CI variables and vaults.
- [ ] Web servers and CI runners: outbound denied except what they need.
- [ ] Rate limits keyed on verified identity as well as IP, strict on login, reset, OTP and sign-up.
- [ ] EDR in blocking mode on every internet-facing server, Linux included.
- [ ] Rotate the oldest live secrets.

## 30 days
- [ ] Short-lived credentials (OIDC) in CI; restricted workflow triggers; protected branches for whatever GitOps deploys.
- [ ] Phishing-resistant MFA for admins; Conditional Access for workload identities; just-in-time roles.
- [ ] Automatic containment with expiry, allowlist and a cap per run (`tools/containment.py` or your SOAR).
- [ ] Decoys on the real hostname for flagged traffic.
- [ ] Object-level authorisation tests on every API; schema enforcement; generic errors.
- [ ] LAPS, gMSA, IMDSv2, basic publishing auth off.

## 90 days
- [ ] Shadow copy of the most exposed application.
- [ ] Continuous testing of your own estate, with scope enforced outside the model.
- [ ] Rehearse: revoke all sessions, tokens and keys at once, then a return by another route.
- [ ] Retire forgotten applications and dormant vendor access.

## LLM gateways (LiteLLM, One API, New API, Dify, Langflow, Ollama...)
- [ ] No default admin password or key; no direct exposure; patched.
- [ ] Budget, rate limit, owner and expiry per key.
- [ ] Log tool names and run `tools/llm_gateway_hunt.py`.
