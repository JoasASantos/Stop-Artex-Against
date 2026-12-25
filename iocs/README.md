# Indicators

`indicators.csv` is the source; `python3 tools/build_feeds.py` writes `feeds/` (text lists and STIX 2.1).

| `action` | Meaning |
|---|---|
| `block` | High confidence, no known legitimate use |
| `vet-then-block` | Check your own logs first, block with an expiry. The FBI asks for this on its list |
| `monitor` | Shared, low-confidence or whole-range. Alert, do not block |
| `hunt` | Search history; meaning depends on context |
| `context` | Legitimate service or benign string. Never block |

- **IPs age in minutes to weeks.** STIX entries expire 90 days after the report. Addresses on the FBI PSA are not all specific to ARTEX.
- Values are live, not defanged, so tools can load them. Do not click.
- `wordlist_order.json` holds truncated hashes and positions of ARTEX's wordlists, not the words.
- Sources are in each row. Rows marked "via ThreatDefence" come from their MIT dataset.
