# Fingerprints: what lasts and what does not

| Signal | Survives | Where |
|---|---|---|
| Decoy or honeytoken touched | Almost everything | `deception/` |
| Short bursts, regular pauses while the model thinks | UA, IP and fork changes. Pause length depends on the model | `artex_hunt.py`: `think_act_cadence` |
| Requests in the order of the bundled wordlist | UA change. Not a custom wordlist | `wordlist_order` |
| One TLS fingerprint behind many User-Agents | UA change. Needs JA3/JA4 in the log | `tls_many_uas` |
| One session, or one TLS fingerprint with errors, on many networks | IP rotation | `rotation_hunt.py` |
| curl, python, ffuf and browser from one source | IP reuse only | `multi_tool` |
| Spec downloaded, then its routes called; write, then read-back | UA and fork changes | `spec_then_api`, `write_readback` |
| `i<intent>` and `zz<intent>` file names, `tasks/<n>/i<n>` paths | UA and IP changes | `detections/sigma/` |
| Canary values | Until the prompt or model changes | `canary_value` |
| ARTEX tool names in LLM requests | Most operators do not change them | `llm_gateway_hunt.py` |
| Console title, favicon | Until rebranded | `console_finder.py` |
| `norma/0.4`, `artex-*`, `spa-api-recon` | Nothing: one line changes it | `ua_branded`, `ua_norma` |
| IP address | Minutes | `iocs/` |

## Checked in the source (BaaRai/ARTEX v0.7.2, commit 9c5069c6)

- `skills/api-recon/scripts/harvest_static.py` and `spider_mpa.py` send `Mozilla/5.0 (spa-api-recon)` and `... spider)`.
- `norma/0.4` is set in the SDK (`BaaRai/Norma`, `tool/webfetch.go`). Any agent built on Norma sends it.
- Workers run in `tasks/<id>/i<N>`, which explains the `i<number>` names seen on victims.
- `ARTEX-Assessment/1.0` is an opt-in label for authorised tests. **Anyone can send it: never allowlist on it.**
- Noise profiles pace requests at 2, 5 or 20 per second per host. They are off by default.
- The recording proxy's CA is `CN=mitmproxy, O=mitmproxy`, the same as any go-mitmproxy.
