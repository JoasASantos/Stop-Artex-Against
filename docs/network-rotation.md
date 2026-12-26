# One attacker, many addresses

Two different things get mixed up. They need different logs.

| | IP rotation | Fast flux |
|---|---|---|
| What moves | The **source** of the attack, through proxies | The addresses behind a **domain** the attacker owns |
| Seen in | Web, WAF and identity logs | DNS logs |
| With ARTEX | Reported: Tor and 50+ addresses within 10 minutes of a block ([S-RM](https://www.s-rminform.com/latest-thinking/artex-in-the-wild-lessons-from-responding-to-agentic-ai-attacks)) | No report found by this project. Included because it hides command and control in general |
| Tool | `rotation_hunt.py web` | `rotation_hunt.py dns` |

![Rotation and fast flux found](img/rotation-hunt.png)

## IP rotation

Blocking addresses one at a time loses. Join them by what does not change:

| Clue | Strength | Normal cause to rule out |
|---|---|---|
| Same session on many networks | Strong | Corporate proxy pool, phone switching networks (2 or 3) |
| Same TLS fingerprint (JA4), many networks, mostly errors | Medium | Popular browser version: that is why errors are required |
| One address is blocked and goes quiet, a new one carries on | Strong with one of the above | Coincidence on busy sites |
| Target list continues where the last address stopped (check by hand) | Strong | Distributed crawler |

```bash
python3 tools/rotation_hunt.py web /var/log/nginx/artex.json
```

The nginx config here logs the first 8 characters of the session cookie as `session`. Never log the whole cookie. JA4 needs a CDN, a proxy or a sensor that provides it.

**Then act on the joined identity, not the IP:** end the session, limit the account or route, challenge the fingerprint together with bad behaviour, send the whole group to the decoy. If you block addresses, block them all at once and with an expiry: many are home connections of uninvolved people.

## Fast flux

A name is suspicious when all of these hold: many addresses (10+), in unrelated networks (5+), short TTL, and new addresses keep appearing.

```bash
python3 tools/rotation_hunt.py dns /var/log/zeek/dns.log --allow your-cdn.example
```

Reads Zeek JSON, Suricata EVE and `{ts, query, answers, TTLs}`. CDNs and large round robins can look alike: check the owner of the networks and the age of the domain before blocking. **Block the name in DNS, not the addresses.** Better still, servers that may only resolve and reach an allowlist make fast flux useless.

## In a SIEM

```kusto
// Entra ID: one user, or one app, from many networks in an hour. Written for this guide, not run in a live tenant.
SigninLogs
| where TimeGenerated > ago(7d)
| extend Net = strcat_array(array_slice(split(IPAddress, "."), 0, 2), ".")
| summarize Networks = dcount(Net), Addresses = dcount(IPAddress), Failures = countif(ResultType != "0"), Agents = dcount(UserAgent)
    by UserPrincipalName, bin(TimeGenerated, 1h)
| where Networks >= 5 and (Failures >= 10 or Agents >= 3)
```

ThreatDefence has [a hunt for one site probed through rotating proxies](../third_party/threatdefence/general/sentinel/hunting/01-one-site-probed-through-rotating-proxies.kql) and [a Zeek script](../third_party/threatdefence/behaviors/zeek/agentic-behaviors/rotating-proxy-probing.zeek).

Practise both with `python3 emulation/artex_emulator.py --offline out/`.
