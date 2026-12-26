#!/usr/bin/env bash
# CI only (root, Ubuntu): installs one server, loads this repository's config, checks routing.
set -euo pipefail
cd "$(dirname "$0")/../.."
export DEBIAN_FRONTEND=noninteractive
inst() { apt-get update -qq && apt-get install -y -qq --no-install-recommends "$@" >/dev/null; }
cert() { openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=test -keyout /etc/ssl/site.key -out /etc/ssl/site.pem 2>/dev/null; }
case "$1" in
  nginx)
    inst nginx-light; systemctl stop nginx || true; cert
    mkdir -p /etc/nginx/artex; echo '8.8.8.8 1;' >/etc/nginx/artex/nginx-artex-flagged.conf; cp edge/nginx/proxy.conf /etc/nginx/artex/
    printf 'events {}\nhttp { include %s/edge/nginx/artex.conf; include %s/edge/nginx/site.example.conf; }\n' "$PWD" "$PWD" >/tmp/n.conf
    nginx -c /tmp/n.conf
    python3 edge/tests/check_edge.py https://127.0.0.1 --rate-limit
    python3 tools/artex_hunt.py /var/log/nginx/artex.json >/tmp/h || true; cat /tmp/h; grep -q ua_branded /tmp/h ;;
  apache)
    inst apache2; systemctl stop apache2 || true; cert
    a2enmod -q ssl rewrite proxy proxy_http headers reqtimeout; a2dissite -q 000-default
    mkdir -p /etc/apache2/artex; echo '8.8.8.8 1;' >/etc/apache2/artex/nginx-artex-flagged.conf; cp edge/apache/artex.conf /etc/apache2/artex/
    cp edge/apache/site.example.conf /etc/apache2/sites-enabled/; echo 'ServerName localhost' >>/etc/apache2/apache2.conf
    apachectl configtest; apachectl start
    python3 edge/tests/check_edge.py https://127.0.0.1
    python3 tools/artex_hunt.py /var/log/apache2/artex.json >/tmp/h || true; cat /tmp/h; grep -q ua_branded /tmp/h ;;
  caddy)
    inst caddy; systemctl stop caddy || true
    export ARTEX_SITE=http://127.0.0.1:8082 ARTEX_LOG=/tmp/caddy.json
    caddy validate --config edge/caddy/Caddyfile --adapter caddyfile
    caddy start --config edge/caddy/Caddyfile --adapter caddyfile
    python3 edge/tests/check_edge.py http://127.0.0.1:8082 ;;
  lighttpd)
    inst lighttpd; systemctl stop lighttpd || true
    { echo 'server.modules = ("mod_access", "mod_proxy")'; echo 'server.document-root = "/var/empty"'; echo 'server.port = 8082'; echo 'server.bind = "127.0.0.1"'; cat edge/lighttpd/artex.conf; } >/tmp/l.conf
    mkdir -p /var/empty; lighttpd -tt -f /tmp/l.conf; lighttpd -f /tmp/l.conf
    python3 edge/tests/check_edge.py http://127.0.0.1:8082 ;;
  haproxy)
    inst haproxy; systemctl stop haproxy || true; cert; cat /etc/ssl/site.pem /etc/ssl/site.key >/etc/haproxy/site.pem
    mkdir -p /etc/haproxy/artex; echo 8.8.8.8 >/etc/haproxy/artex/haproxy-artex.lst
    { printf 'defaults\n  mode http\n  timeout connect 5s\n  timeout client 30s\n  timeout server 30s\n'; cat edge/haproxy/artex.cfg; } >/tmp/h.cfg
    haproxy -c -f /tmp/h.cfg; ss -ltnp | grep ':443 ' || true; haproxy -D -f /tmp/h.cfg
    python3 edge/tests/check_edge.py https://127.0.0.1 --rate-limit ;;
  traefik)
    docker run -d --name edge --network host -v "$PWD/edge/traefik:/c:ro" traefik:v3.1 --providers.file.filename=/c/dynamic.yml --entryPoints.web.address=127.0.0.1:8082
    sleep 4
    python3 edge/tests/check_edge.py http://127.0.0.1:8082 --rate-limit --no-query || { docker logs edge; exit 1; } ;;
  *) echo "unknown server $1" >&2; exit 2 ;;
esac
