# IOC playbook

Indicators catch yesterday's attack. Use them to answer "were we hit?" and to block what is certainly bad. For tomorrow's attack, use [behaviour and decoys](../docs/fingerprints.md).

Full set: [`iocs/indicators.csv`](../iocs/indicators.csv) (412, each with a source and an action) and [`iocs/feeds/`](../iocs/feeds). For other frameworks: [`feeds/by-framework`](../third_party/threatdefence/feeds/by-framework).

## Where to load what

| Indicator | Load into | Mode |
|---|---|---|
| Hashes marked `block` | EDR custom indicators | Block |
| Domains marked `block` | DNS filter, proxy, firewall | Block and alert |
| IPs marked `vet-then-block` | SIEM first, then firewall | Search your logs, then block with an expiry |
| IPs marked `monitor` | SIEM | Alert only |
| User-Agents | WAF, SIEM (web **and** CloudTrail) | Send to decoy or alert |
| Canary values, file names, strings | SIEM, EDR hunt, YARA | Hunt |
| Console title and favicon | External attack-surface tool, `console_finder.py` | Your own ranges |
| Tool names in LLM requests | LLM gateway | Alert |

Refresh weekly. Remove IPs after 90 days unless seen again. Never load rows marked `context`.

## Hunt first: high-signal indicators

| Look for | Where | Why |
|---|---|---|
| `zz_no_such_user_9f3a`, `precheck.not-a-user@example.invalid`, `zzq.nonexistent9x7`, `nonexistent-i3185` | Identity and app logs | Made-up values repeated across victims (Unit 42) |
| `/zzz-nonexistent-xyz123`, `state=notvalidb64!!` | Web logs | "Not found" and OAuth probes (Wiz, via ThreatDefence) |
| `X-ARTX-KEY`, `ARTX_PERSIST_OK`, `ARTEX_WRITE_PROBE` | Web logs, web root, databases | Web shell key and markers (Eye Security) |
| `artex-probe-<5 digits>`, account `ArtexProbe` | Files, directory | Test artifacts (Google) |
| `i<3-5 digits>.asp/.aspx/.php/.jsp`, `zz<4-5 digits>*` | Web root | Names from the intent counter (S-RM, Microsoft) |
| `C:\ProgramData\artx5v\` and comments starting `art18-` | Endpoints, admin logs | VAPOR PANDA (CrowdStrike) |
| `C:\ProgramData\zz9911probe\`, `zz9911*.vbs/.ps1/.exe`, `/zz9911b/` | Endpoints, proxy | DEUTZ SerDia updater compromise (Microsoft) |
| User-Agents `artex-*`, `ARTEX-worker/1.0`, `Mozilla/5.0 ARTeX` | **CloudTrail** and web logs | AWS intrusions (Datadog) |
| `azure-toolkit/1.0` | Entra sign-ins, Graph activity | Storm-0940 (Microsoft) |
| Scheduled task `Microsoft_UPDATES`, or a fake Edge update task running every 30 minutes | Windows, SQL Server hosts | Operator toolkit (Fortinet, via ThreatDefence) |
| `nginxmysql.com`, `sqlserver-sqlite.com`, `www.ddduuuppp.com` | DNS, proxy | BLOODALCHEMY command and control (CrowdStrike) |
| `*.zhzy999.net`, `*.vietnam852.com`, `site.jiancai008.com` | DNS, proxy | Payload hosts (ThreatDefence, Fortinet) |

One hit is a reason to look, not a verdict. `ARTEX-Assessment/1.0` may be an authorised test: confirm it with your contracts, never with the header.

## Hunt in 15 minutes

```bash
# 1. behaviour and known strings in web logs
python3 tools/artex_hunt.py /var/log/nginx/access.log --json > hunt.json

# 2. known domains in DNS or proxy logs
grep -Fi -f iocs/feeds/domain.block.txt -f iocs/feeds/domain.hunt.txt /var/log/dns.log

# 3. canary values and markers anywhere
grep -rEi 'zz_no_such_user|zzq\.nonexistent|nonexistent-i[0-9]+|X-ARTX-KEY|ARTX_PERSIST_OK|ARTEX_WRITE_PROBE' /var/log /var/www

# 4. scripts named after the intent counter (GNU find, Linux)
find /var/www -type f -regextype posix-extended -iregex '.*/(i[0-9]{3,5}|zz[0-9]{4,5}[a-z0-9]*)\.(aspx?|jsp|php)'

# 5. traces on a host
sudo python3 tools/artex_host_triage.py
```

```kusto
// Microsoft Defender XDR / Sentinel: files. Adjust the period to your retention.
DeviceFileEvents
| where Timestamp > ago(30d)
| where FolderPath has_any (@"\ProgramData\artx5v", @"\ProgramData\zz9911probe")
    or FileName matches regex @"(?i)^(i\d{3,5}|zz\d{4,5}\w*)\.(aspx?|ashx|jsp|php|vbs|ps1)$"
| project Timestamp, DeviceName, FolderPath, FileName, InitiatingProcessFileName, SHA256
```

```sql
-- CloudTrail in Athena. Change the table name to yours.
SELECT eventtime, useridentity.arn, sourceipaddress, useragent, eventname
FROM cloudtrail_logs
WHERE eventtime > '2026-08-01'
  AND regexp_like(lower(useragent), '(^|[^a-z])(artex|artx)([^a-z]|$)')
ORDER BY eventtime;
```

The KQL and SQL above were written for this guide and **not run** in a live tenant. More tested content: [ThreatDefence hunting order](../third_party/threatdefence/frameworks/artex/hunting-order.md).

## If you find something

Stop and go to [incident response](../docs/incident-response.md). Do not block the first IP: list everything, then contain it all at once.
