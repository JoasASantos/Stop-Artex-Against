# Adversary emulation

Practise against an ARTEX-like agent before you meet a real one. The emulator reproduces the **rhythm, order and traces**, not the intelligence or the damage.

![Offline run and scorecard](../docs/img/emulation-scorecard.png)

## Three ways to use it

| | Sends traffic? | Use it to |
|---|---|---|
| **1. Offline** | No | Load realistic web and DNS logs into your SIEM and see what fires |
| **2. Lab** | Only inside your machine | Watch the behaviour live, tune the hunter |
| **3. Your staging site** | Yes, after proof of control | Test WAF, rate limits, alerts and people |

```bash
# 1. Offline: web.jsonl, dns.jsonl and truth.json (the answer key)
python3 emulation/artex_emulator.py --offline out/
python3 emulation/scorecard.py out/

# 2. Lab: a fake application that only looks vulnerable
python3 emulation/lab_target.py --block-after 40 &
python3 emulation/artex_emulator.py --target http://127.0.0.1:8090 --pause 9

# 3. Staging: publish the token it prints, then run
python3 emulation/artex_emulator.py --init-scope staging.example.com
python3 emulation/artex_emulator.py --target https://staging.example.com
```

On hosts, to test EDR:

```powershell
.\emulation\endpoint\Invoke-AgenticEmulation.ps1 -List
.\emulation\endpoint\Invoke-AgenticEmulation.ps1 -Test All -WhatIf        # shows, changes nothing
.\emulation\endpoint\Invoke-AgenticEmulation.ps1 -Test All -Confirm:$false
.\emulation\endpoint\Invoke-AgenticEmulation.ps1 -Cleanup
```
```bash
emulation/endpoint/agentic_emulation.sh list
emulation/endpoint/agentic_emulation.sh run --yes
emulation/endpoint/agentic_emulation.sh cleanup
```

## What it emulates

| Phase | ATT&CK | Behaviour | Where you should see it |
|---|---|---|---|
| `baseline` | T1595.003 | Asks for a path that cannot exist | Web log: `canary_value` |
| `harvest` | T1594 | Page, bundle, source map, spec, then the routes in the spec | `spec_then_api`, `ua_branded` |
| `discover` | T1595.003 | Fast discovery; when blocked, thinks, then returns with a new IP and User-Agent | `rotation_hunt.py`, `wordlist_order` |
| `identity` | T1110.003 | Nonexistent user, small spray, unsigned JWT | IdP logs, `jwt_none` |
| `probe` | T1190 | Injection, traversal, template and metadata shapes | WAF, application errors |
| `upload` | T1505.003 | `i4028.aspx` written and read back at once | Web root monitoring, `write_readback` |
| Endpoint | T1033, T1053.005, T1074.001, T1505.003, T1552, T1558.003 | Discovery burst, renamed shell, marker files, disabled task, sweep of fake secrets | EDR, Sysmon, event 4769 |

## How faithful is it?

| Taken from ARTEX's code or incident reports | Not reproduced |
|---|---|
| User-Agents, spec-then-routes order, `i<number>` names, canary values | Decisions by a model: the order here is fixed |
| Short bursts and pauses of about 27 s (Unit 42 saw 25 to 31) | Several workers at once. Run copies with different `--seed` |
| Return from new addresses after a block (S-RM) | Real proxies. Addresses are simulated in the lab and offline |
| Wordlist order, if you pass `--wordlist` with ARTEX's `common.txt` | Working exploits, credential theft, lateral movement, persistence |

Passing this exercise means your sensors see these traces. It does **not** mean you would stop a real operator.

## Safety, by design

- Outside this machine it refuses to run unless the target serves a token that only its owner could place, valid for 30 days at most.
- Login, attack-shaped and upload phases need `--attack-shapes` outside the lab. They can create log noise, lock test accounts (names end in `@example.invalid`) or write marker files: use staging, not production.
- At most 20 requests per second and 1,500 per run. No redirects followed, no response stored.
- Every live request carries `X-Agentic-Emulation`, so the exercise can be told from an attack. Do not detect on it.
- The endpoint scripts never dump credentials, disable protection, download or touch another host. `-Cleanup` removes only what they created.

## A purple-team hour

1. Tell the SOC lead, not the analysts. Agree a stop word.
2. Run phase by phase (`--phases baseline,harvest`), writing down the time.
3. For each: did an alert fire? Did a person see it? After how long?
4. Fix the largest gap, and run it again.
5. Continue with the [tabletop](../plan/tabletop.md).

For wider coverage combine it with [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team), [MITRE Caldera](https://github.com/mitre/caldera) and, for cloud, [Stratus Red Team](https://github.com/DataDog/stratus-red-team).
