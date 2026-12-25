# Robust architecture

The aim is that no single mistake gives an agent a full path. Each zone has its own identity, its own exits and its own alarm.

```
                    Internet
                       │
             CDN / WAF (blocking)          only the WAF reaches the origin
                       │
              reverse proxy ───────────────► DECOY / SHADOW   (flagged traffic)
                       │                      synthetic data, no route inward
 ┌─────────────────────▼─────────────────────┐
 │ ZONE 1  web and API      no secrets on disk │── egress proxy ─► allowlist only
 ├─────────────────────┬─────────────────────┤
 │ ZONE 2  services         mTLS, own identity │
 ├─────────────────────┬─────────────────────┤
 │ ZONE 3  data             queries only from  │
 │                          zone 2, row limits │
 └─────────────────────┴─────────────────────┘
   ZONE M  management: IdP, hypervisor, EDR console, backup, CI/CD
           only from admin workstations, MFA, just-in-time, recorded
   ZONE B  immutable backup: separate account and credentials, no domain trust
   ZONE L  logs: write-only for everyone else
```

## Design rules

1. **Identity is the real perimeter.** Every service has its own identity. No shared accounts, no long-lived keys. Cloud, directory and backup admins are different accounts.
2. **Deny outbound.** A compromised web server that cannot call out has no tunnel, no `webhook.site`, no payload download.
3. **Management is a separate world.** Hypervisor, EDR, backup and identity consoles never share a network or password with what they manage.
4. **Logs and backups survive a domain admin.** Separate account, deletion locked.
5. **Assume the edge fails.** WAF rules buy minutes. The application still checks authorisation on every object.
6. **Build everything so it can be thrown away.** Rebuilding from code beats cleaning an infected server.
7. **Kill switches exist and are tested:** egress off, all sessions revoked, all app credentials disabled, one site offline.
8. **Decoys live in every zone**, not only at the edge.

## How each step dies

| The agent tries | Prevents | Detects | Contains |
|---|---|---|---|
| Map the app from docs and source maps | Not in production | Lure path, spec-then-routes pattern | Route to decoy |
| Forge the client IP to dodge limits | Header trusted only from your proxy; limits by identity | One session on many IPs | Limit the identity |
| Spray passwords | Phishing-resistant MFA, no legacy auth | Many users per source, nonexistent users | Lock the source and the targeted flow |
| Exploit an upload | Uploads stored where nothing executes | New script in the web root | Isolate the server |
| Run a web shell | Low-privilege service account, EDR blocking | Web process starts a shell | Isolate, rebuild |
| Read cloud metadata | IMDSv2, narrow role | Role used from outside the server | Revoke role sessions |
| Call home or tunnel | Egress allowlist | DNS and proxy denials | Egress off |
| Find secrets | None on disk, short-lived tokens | Honeytoken used | Rotate by blast radius |
| Kerberoast, DCSync | gMSA, tiered admin, few replication rights | Identity sensor on every domain controller | Disable the account, reset |
| Add credentials to a cloud app | App management policy, admin consent | Alert on every new credential | Disable the app, revoke tokens |
| Push a malicious commit to GitOps | Protected branch, two reviewers, admission policy | Unusual author, privileged pod | Pause sync, roll back |
| Delete backups | Immutable, separate account | Deletion attempt | Already contained by design |
| Come back | Fix the entry and the shortcuts | Honeytokens left in place | Same plan, already rehearsed |

## By environment

| You run | Minimum robust version |
|---|---|
| **Only SaaS** (email, CRM, files) | SSO for everything, phishing-resistant MFA, app consent by admin only, external sharing limited, a backup outside the provider |
| **Cloud** | Separate accounts for production, logs and backup; organisation-wide guardrails; no static keys; private endpoints |
| **On-premises** | Zones above with VLANs and firewalls; tiered Active Directory; hypervisor management isolated |
| **Hybrid** | Break the link: on-premises admins are not cloud admins, and the sync server is treated as a domain controller |
| **Kubernetes** | Admission policy blocks privileged pods; network policy denies by default; no node role with broad cloud rights; GitOps repository protected |
| **OT** | DMZ with no direct IT-to-OT route; passive monitoring; manual operation possible |

## More techniques

- **Moving credentials:** issue tokens per task, valid for minutes. A stolen one is dead before it is reused.
- **Bind sessions** to a device or key (DPoP, mutual TLS), so a copied cookie does not work elsewhere.
- **Tarpit with a budget:** slow answers for flagged clients only, with a cap on connections so it does not hurt you.
- **Canary routes in the API spec:** an endpoint that exists only in a decoy spec. Whoever calls it has read it.
- **Per-client watermarks:** unique values in each decoy response, so stolen data names the thief (`decoy_server.py` does this for credentials).
- **Two-person rule** for new admins, new app credentials, mass exports and backup deletion.
- **Change freeze by signal:** a honeytoken hit pauses deployments and new privileges until someone looks.
