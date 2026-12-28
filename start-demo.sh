#!/usr/bin/env bash
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lab"
COMPOSE="docker compose -f docker-compose.yml -f docker-compose.demo.yml"

echo "[1/6] Starting containers..."
cd "$LAB_DIR"
$COMPOSE up -d

echo "[2/6] Configuring IPsec certs & starting strongSwan..."
$COMPOSE exec -T gw-hq sh -c '
  mkdir -p /etc/swanctl/x509 /etc/swanctl/private /etc/swanctl/x509ca /etc/swanctl/x509crl
  cp -f /work/pki/issued/gw-hq/gw-hq.crt /etc/swanctl/x509/
  cp -f /work/pki/issued/gw-hq/gw-hq.key /etc/swanctl/private/
  cp -f /work/pki/root/certs/root.crt /work/pki/issuing/certs/issuing.crt /etc/swanctl/x509ca/
  cp -f /work/pki/crl/all.crl /etc/swanctl/x509crl/ 2>/dev/null || true
'
$COMPOSE exec -T gw-hq pkill charon 2>/dev/null || true
$COMPOSE exec -d gw-hq /usr/lib/ipsec/charon
sleep 2
$COMPOSE exec -T gw-hq swanctl --load-all

$COMPOSE exec -T gw-branch sh -c '
  mkdir -p /etc/swanctl/x509 /etc/swanctl/private /etc/swanctl/x509ca /etc/swanctl/x509crl
  cp -f /work/pki/issued/gw-branch/gw-branch.crt /etc/swanctl/x509/
  cp -f /work/pki/issued/gw-branch/gw-branch.key /etc/swanctl/private/
  cp -f /work/pki/root/certs/root.crt /work/pki/issuing/certs/issuing.crt /etc/swanctl/x509ca/
  cp -f /work/pki/crl/all.crl /etc/swanctl/x509crl/ 2>/dev/null || true
'
$COMPOSE exec -T gw-branch pkill charon 2>/dev/null || true
$COMPOSE exec -d gw-branch /usr/lib/ipsec/charon
sleep 2
$COMPOSE exec -T gw-branch swanctl --load-all
$COMPOSE exec -T gw-branch swanctl --initiate --child branch-to-hq || true

echo "[3/6] Starting Nginx (web-hq :8443)..."
$COMPOSE exec -T web-hq sh -c 'cp -r /work/demo/hq_portal/* /work/tls/html/ 2>/dev/null || true'
docker compose -f docker-compose.yml -f docker-compose.demo.yml exec -T web-hq sh -c "cp -f /work/tls/nginx/*.conf /etc/nginx/conf.d/ && rm -f /etc/nginx/sites-enabled/default"
$COMPOSE exec -T web-hq nginx -t
$COMPOSE exec -T web-hq nginx -s reload 2>/dev/null || $COMPOSE exec -d web-hq nginx -g "daemon off;"

echo "[4/6] Starting Kerberos KDC (:8800) & Service..."
$COMPOSE exec -T kdc pkill -f kdc.py 2>/dev/null || true
$COMPOSE exec -d kdc python3 /work/auth_protocols/kdc.py
$COMPOSE exec -T web-hq pkill -f service.py 2>/dev/null || true
$COMPOSE exec -d web-hq python3 /work/auth_protocols/service.py

echo "[5/6] Configuring WAN mirroring (no loop) & starting demo portals..."
$COMPOSE exec -T attacker sysctl -w net.ipv4.ip_forward=0
$COMPOSE exec -T gw-hq sh -c '
  iptables -t mangle -F
  iptables -t mangle -A PREROUTING -i eth1 -s 172.16.6.20 -d 172.16.6.10 -j TEE --gateway 172.16.6.66
  iptables -t mangle -A POSTROUTING -o eth1 -s 172.16.6.10 -d 172.16.6.20 -j TEE --gateway 172.16.6.66
'
$COMPOSE exec -T client-br pkill -f app.py 2>/dev/null || true
$COMPOSE exec -d client-br python3 /work/demo/branch_app/app.py
$COMPOSE exec -T attacker pkill -f monitor.py 2>/dev/null || true
$COMPOSE exec -d attacker python3 /work/demo/wan_monitor/monitor.py

echo "[6/6] Quick Verification..."
$COMPOSE exec -T gw-branch swanctl --list-sas | grep -E "campus-vpn|INSTALLED|AES_GCM" || true
$COMPOSE exec -T client-br ping -c 2 10.6.1.10

echo ""
echo "Ready! Open in browser:"
echo "  HQ Portal:     https://127.0.0.1:8443/"
echo "  Branch Portal: http://127.0.0.1:8080/"
echo "  WAN Radar:     http://127.0.0.1:9000/"