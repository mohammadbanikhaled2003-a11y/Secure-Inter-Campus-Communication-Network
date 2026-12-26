#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_DIR="$ROOT_DIR/lab"

echo "[1/5] Starting the 6 containers..."
cd "$LAB_DIR"
docker compose up -d

echo "[2/5] Starting strongSwan (charon) & loading IPsec tunnel..."
# Find charon binary path inside gw-hq (fallback to /usr/lib/ipsec/charon)
CHARON_BIN=$(docker compose exec -T gw-hq sh -c 'command -v charon || find /usr -name charon -type f 2>/dev/null | head -n1 || true' | tr -d '\r')
CHARON_BIN="${CHARON_BIN:-/usr/lib/ipsec/charon}"
echo "  -> Using charon: $CHARON_BIN"

for gw in gw-hq gw-branch; do
  docker compose exec -T "$gw" sh -c "
    cp -f /work/pki/issued/$gw/$gw.crt /etc/swanctl/x509/ 2>/dev/null || true
    cp -f /work/pki/issued/$gw/$gw.key /etc/swanctl/private/ 2>/dev/null || true
    cp -f /work/pki/root/certs/root.crt /work/pki/issuing/certs/issuing.crt /etc/swanctl/x509ca/ 2>/dev/null || true
    cp -f /work/pki/crl/all.crl /etc/swanctl/x509crl/ 2>/dev/null || true
  "
  docker compose exec -T "$gw" sh -c "pkill -x charon 2>/dev/null || true"
  docker compose exec -d "$gw" "$CHARON_BIN"
done

sleep 2
docker compose exec -T gw-hq swanctl --load-all
docker compose exec -T gw-branch swanctl --load-all
docker compose exec -T gw-branch swanctl --initiate --child branch-to-hq || true

echo "[3/5] Starting Kerberos KDC & protected service..."
docker compose exec -d kdc python3 /work/auth_protocols/kdc.py
docker compose exec -d web-hq python3 /work/auth_protocols/service.py

echo "[4/5] Starting Nginx (with TLS/mTLS config)..."
docker compose exec -T web-hq sh -c '
  cp -f /work/tls/nginx/*.conf /etc/nginx/conf.d/ 2>/dev/null || true
  rm -f /etc/nginx/sites-enabled/default 2>/dev/null || true
  nginx -t
'
docker compose exec -T web-hq sh -c 'pkill nginx 2>/dev/null || true'
docker compose exec -d web-hq nginx -g "daemon off;"

echo "[5/5] Running acceptance tests (T1 - T13)..."
cd "$ROOT_DIR"
bash tests/run_all.sh
