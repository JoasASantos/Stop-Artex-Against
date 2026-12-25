# Incident response

Assume three things: several attack chains at once, footholds you have not found, and a return.

## 1. First 15 minutes
- Name one decision-maker. Open a channel the attacker cannot read (not the tenant or repo they may hold).
- Preserve: extend log retention, snapshot disks and memory, copy the web root, export cloud and identity audit logs.
- **Do not block the first IP you see.** It costs the attacker minutes and tells them you are there. The exception is active destruction or exfiltration: then cut first.

## 2. Scope
Look for all of these before containing:
- web shells (`i<number>`, `zz<number>`, recently written scripts), tunnels, scheduled tasks, cron, systemd units
- accounts, app credentials, consents and roles created since the first event
- access keys, OAuth tokens, deploy keys, CI runners, commits to anything GitOps deploys
- vendor and MSP access in both directions
- LLM keys and unusual spend

`sudo python3 tools/artex_host_triage.py` helps on each host. It finds ARTEX traces, not every backdoor.

## 3. Contain everything in one window
1. Cut server egress.
2. Isolate known hosts.
3. Disable added accounts, apps, runners and roles.
4. Revoke sessions **and** refresh tokens **and** keys, together. A password change alone leaves tokens alive.
5. Rotate by blast radius: identity and signing keys, CI/CD, cloud, databases, then the rest.
6. Restrict or take down the vulnerable application.

Resist the urge to do these one at a time.

## 4. Recover
- Rebuild rather than clean. Verify the commit and image you deploy.
- Fix the entry **and** the shortcuts used afterwards.
- Leave honeytokens where the attacker already looked.

## 5. Expect the return
Watch for at least 30 days: other applications, partners, the MSP, old credentials. Keep the alerts from step 2.

## Handling evidence
Artifacts are hostile. Do not execute, import, unpickle, or run `git` inside collected folders. If you use AI to analyse, give it read-only copies and no access to production.

Report to your national CERT or police. FBI/IC3 asks for ARTEX reports in the US: [FLASH-20261113-001](https://www.ic3.gov/CSA/2026/261113.pdf).
