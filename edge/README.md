# Web server configurations

All of them do the same: hide API specs and source maps, and send agents that announce themselves, canary values and lure paths to the [decoy](../deception/README.md), while everyone else reaches the application.

| Server | File | Limit per client | Tested in CI |
|---|---|---|---|
| nginx | [`nginx/`](nginx) | Yes, 429 | Routing and limit, real server |
| Apache 2.4 | [`apache/`](apache) | Needs mod_evasive or ModSecurity | Routing, real server |
| HAProxy | [`haproxy/`](haproxy) | Yes, 429 | Routing and limit, real server |
| Caddy 2 | [`caddy/`](caddy) | Needs a plugin | Routing, real server |
| lighttpd | [`lighttpd/`](lighttpd) | No: use the CDN or balancer | Routing, real server |
| Traefik 3 | [`traefik/`](traefik) | Yes, 429 | Routing and limit, real server. Canary values in the query string are not matched |
| IIS 10 | [`iis/`](iis) | Yes, in logging mode first | **No**, only valid XML |
| ModSecurity, Coraza | [`modsecurity/`](modsecurity) | Not included | Rules in the Coraza engine, by hand |

Application at `127.0.0.1:8080`, decoy at `127.0.0.1:8099`: change both.

## Before production

1. Replace names, certificates and addresses.
2. Check that `/.env` and `/backup` are not real paths in your application.
3. Behind a CDN, set the trusted proxy ranges **first**. Otherwise you limit the CDN, or believe a forged address.
4. No decoy yet? Point flagged traffic at a 403 instead.
5. Run `python3 edge/tests/check_edge.py https://your-staging` with the app and decoy stopped: it starts fake ones on 8080 and 8099.

## What this buys

User-Agent rules catch careless operators only; one line of configuration defeats them. The lasting parts are hidden specs, limits, lures and the log. Authorisation in the application still has to hold when the edge fails.
