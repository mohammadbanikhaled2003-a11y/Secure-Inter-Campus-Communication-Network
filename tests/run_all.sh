#!/usr/bin/env bash
set -uo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
LAB_DIR="${ROOT_DIR}/lab"
LOG="${ROOT_DIR}/evidence/sanitized_logs/run_all.log"
mkdir -p "$(dirname "$LOG")"

pass() { echo "[PASS] $1" | tee -a "$LOG"; }
fail() { echo "[FAIL] $1" | tee -a "$LOG"; }

echo "=== SCP Group 06 Acceptance Tests ($(date -u)) ===" > "$LOG"

cd "$LAB_DIR"

# T1: Certificate chain verification
if docker compose exec -T client-br openssl verify -CAfile /work/pki/root/certs/root.crt -untrusted /work/pki/issuing/certs/issuing.crt /work/pki/issued/portal/portal.crt /work/pki/issued/gw-hq/gw-hq.crt /work/pki/issued/gw-branch/gw-branch.crt /work/pki/issued/staff01/staff01.crt >>"$LOG" 2>&1; then
  pass "T1 - PKI certificate chain verification"
else
  fail "T1 - PKI certificate chain verification"
fi

# T2: Crypto tool RFC vectors & tamper tests
if docker compose exec -T client-br python3 /work/crypto/tests/test_scpcrypt.py >>"$LOG" 2>&1; then
  pass "T2 - Crypto tool known-answer & tamper tests"
else
  fail "T2 - Crypto tool known-answer & tamper tests"
fi

# T3: Valid staff cert accesses /staff/
if docker compose exec -T client-br curl -sf -o /dev/null --cacert /work/pki/root/certs/root.crt --cert /work/pki/issued/staff01/staff01.crt --key /work/pki/issued/staff01/staff01.key https://portal.g06.scp.lab/staff/; then
  pass "T3 - mTLS /staff/ allowed for valid staff01"
else
  fail "T3 - mTLS /staff/ allowed for valid staff01"
fi

# T4: Revoked staff03 cert refused
CODE=$(docker compose exec -T client-br curl -s -o /dev/null -w "%{http_code}" --cacert /work/pki/root/certs/root.crt --cert /work/pki/issued/staff03/staff03.crt --key /work/pki/issued/staff03/staff03.key https://portal.g06.scp.lab/staff/)
if [ "$CODE" = "400" ] || [ "$CODE" = "403" ]; then
  pass "T4 - mTLS /staff/ refused revoked staff03 (HTTP $CODE)"
else
  fail "T4 - mTLS /staff/ refused revoked staff03 (got HTTP $CODE)"
fi

# T7: IPsec tunnel active & ESP state present
if docker compose exec -T gw-branch swanctl --list-sas | grep -q "INSTALLED"; then
  pass "T7 - IKEv2/IPsec ESP tunnel INSTALLED"
else
  fail "T7 - IKEv2/IPsec ESP tunnel INSTALLED"
fi

# T11: KDC login & mutual auth (valid succeeds, wrong fails)
if docker compose exec -T client-br python3 /work/auth_protocols/client.py --save-ap /tmp/ap_test.json >>"$LOG" 2>&1 \
   && ! docker compose exec -T client-br python3 /work/auth_protocols/client.py --password wrongpass >>"$LOG" 2>&1; then
  pass "T11 - Kerberos-style auth valid OK & wrong password refused"
else
  fail "T11 - Kerberos-style auth"
fi

# T12b: Replay rejected by hardened service
if ! docker compose exec -T client-br python3 /work/auth_protocols/client.py --replay-file /tmp/ap_test.json >>"$LOG" 2>&1; then
  pass "T12b - Replay attack rejected by hardened service"
else
  fail "T12b - Replay attack rejected by hardened service"
fi

# T13: Secret scan check (ensure no private keys/env tracked in Git)
cd "$ROOT_DIR"
if [ -d .git ] && git ls-files | grep -Eq '(\.key$|\.env$|\.p12$|\.keylog$)'; then
  fail "T13 - Sensitive file tracked in Git!"
else
  pass "T13 - No private keys/.env tracked in Git"
fi

echo "Done. Log saved to: $LOG"
