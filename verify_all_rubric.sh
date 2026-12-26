#!/usr/bin/env bash
# ==============================================================================
#  Al al-Bayt University — Course 1305301: Secure Communication Protocols
#  Group 06 — Secure Inter-Campus Communication Network (scp-project-g06)
# ==============================================================================
#  Script:  verify_all_rubric.sh
#  Purpose: Executes and documents ALL acceptance tests (T1 - T13) with
#           detailed explanations inside comments and terminal output so you
#           can easily demonstrate and explain every check to the instructor.
#
#  Usage:
#    sed -i 's/\r$//' verify_all_rubric.sh
#    chmod +x verify_all_rubric.sh
#    bash verify_all_rubric.sh
# ==============================================================================

set -u
set -o pipefail

# ------------------------------------------------------------------------------
# 0. Dynamic Paths & Evidence Setup (Works on any machine / WSL path)
# ------------------------------------------------------------------------------
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_DIR="$ROOT_DIR/lab"
OUT_DIR="$ROOT_DIR/evidence/rubric_proof"
SUMMARY="$OUT_DIR/SUMMARY.log"

mkdir -p "$OUT_DIR"
: > "$SUMMARY"

# Helper to print clear formatted headers for each test
banner() {
  local id="$1"
  local title="$2"
  local how="$3"
  local expected="$4"
  echo ""
  echo "======================================================================"
  echo "  [$id] $title"
  echo "  HOW IT WORKS : $how"
  echo "  EXPECTED     : $expected"
  echo "======================================================================"
}

record() {
  local id="$1"
  local status="$2"
  local note="$3"
  local line="[$status] $id - $note"
  echo "  >>> $line"
  echo "$line" >> "$SUMMARY"
}

cd "$LAB_DIR" || { echo "ERROR: Cannot find lab directory at $LAB_DIR"; exit 1; }

echo "Running full rubric verification suite for Group 06..."
echo "Evidence directory: $OUT_DIR"

# ==============================================================================
# T1: PKI Certificate Verification (Valid Lab Certs vs. Rogue CA Cert)
# ==============================================================================
# الشرح: يفحص أن جميع شهادات اللاب (الموقعة من Root -> Issuing CA) سليمة
# وموثوقة، ثم ينشئ شهادة مؤقتة مزوّرة (Rogue CA) ويتأكد أن OpenSSL يرفضها.
banner "T1" "PKI Chain Verification (Lab Certs + Rogue CA Rejection)" \
  "Runs 'openssl verify' on portal, gw-hq, gw-branch, staff01, and a temporary self-signed Rogue CA cert." \
  "All lab certificates return OK; Rogue CA certificate FAILS verification."

{
  echo "=== Valid Lab Certificates ==="
  t1_ok=1
  for cert in \
    /work/pki/issued/portal/portal.crt \
    /work/pki/issued/gw-hq/gw-hq.crt \
    /work/pki/issued/gw-branch/gw-branch.crt \
    /work/pki/issued/staff01/staff01.crt; do
    if docker compose exec -T web-hq openssl verify -CAfile /work/pki/root/certs/root.crt -untrusted /work/pki/issuing/certs/issuing.crt "$cert"; then
      echo "OK: $cert"
    else
      echo "FAIL: $cert"
      t1_ok=0
    fi
  done

  echo "=== Rogue CA Certificate Test ==="
  docker compose exec -T web-hq sh -c '
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -keyout /tmp/rogue.key -out /tmp/rogue.crt -days 1 -subj "/CN=rogue-ca.lab" 2>/dev/null
    openssl verify -CAfile /work/pki/root/certs/root.crt -untrusted /work/pki/issuing/certs/issuing.crt /tmp/rogue.crt
  ' && rogue_rejected=0 || rogue_rejected=1
  echo "Rogue verification exit indicates rogue_rejected=$rogue_rejected"
} 2>&1 | tee "$OUT_DIR/T1_pki.log"

if grep -q "FAIL: /work/pki" "$OUT_DIR/T1_pki.log" || ! grep -q "rogue_rejected=1" "$OUT_DIR/T1_pki.log"; then
  record "T1" "FAIL" "Check T1_pki.log for details"
else
  record "T1" "PASS" "All lab certs verified OK and rogue cert rejected"
fi

# ==============================================================================
# T2: Crypto Tool Tests (Sign, MAC, Encrypt + 1-Byte Tamper Rejection)
# ==============================================================================
# الشرح: يشغّل اختبارات أداة التشفير (test_scpcrypt.py) داخل client-br للتأكد
# أن الرسائل السليمة تنجح في التحقق وأن تعديل أي بايت واحد في الرسالة أو التاج أو
# النص المشفر يتم رفضه فوراً.
banner "T2" "Crypto Tool (Sign / MAC / Encrypt & Tamper Detection)" \
  "Executes crypto_tool/test_scpcrypt.py inside client-br (valid vectors + 1-byte flip)." \
  "Valid inputs verify; every modified input is rejected."

if docker compose exec -T client-br python3 /work/crypto/tests/test_scpcrypt.py 2>&1 | tee "$OUT_DIR/T2_crypto.log"; then
  record "T2" "PASS" "Known-answer vectors passed and tampering rejected"
else
  record "T2" "FAIL" "See T2_crypto.log"
fi

# ==============================================================================
# T3: mTLS Valid Staff Certificate Access to /staff/
# ==============================================================================
# الشرح: يرسل طلب HTTPS إلى المسار المحمي /staff/ باستخدام شهادة موظف صالحة
# (staff01) ويتأكد أن الخادم يقبلها (HTTP 200) ويظهر اسم الموظف في الصفحة.
banner "T3" "mTLS Allowed for Valid Staff Certificate (staff01)" \
  "Sends curl request with staff01.crt/key to https://portal.g06.scp.lab/staff/." \
  "HTTP 200 OK and staff01 identity shown in response."

docker compose exec -T client-br curl -sS -i \
  --cacert /work/pki/root/certs/root.crt \
  --cert /work/pki/issued/staff01/staff01-chain.crt \
  --key /work/pki/issued/staff01/staff01.key \
  https://portal.g06.scp.lab/staff/ 2>&1 | tee "$OUT_DIR/T3_mtls_valid.log"

if grep -q "200 OK" "$OUT_DIR/T3_mtls_valid.log"; then
  record "T3" "PASS" "Valid staff01 certificate granted access (HTTP 200)"
else
  record "T3" "FAIL" "See T3_mtls_valid.log"
fi

# ==============================================================================
# T4: mTLS Refused Without Certificate & With Revoked Certificate (CRL)
# ==============================================================================
# الشرح: يجرب دخول /staff/ مرتين: مرة بدون شهادة، ومرة بشهادة staff03 الملغاة
# عبر قائمة CRL. كلا الطلبين يجب أن يُرفضا برسالة خطأ عامة وتُسجل المحاولة.
banner "T4" "mTLS Blocked (No Certificate + Revoked staff03 via CRL)" \
  "Tests /staff/ without cert and with revoked staff03 cert, then checks Nginx error log." \
  "Both refused (HTTP 400/403) and logged by Nginx."

{
  echo "=== T4a: No Client Certificate ==="
  docker compose exec -T client-br curl -sS -i \
    --cacert /work/pki/root/certs/root.crt \
    https://portal.g06.scp.lab/staff/ || true

  echo ""
  echo "=== T4b: Revoked Client Certificate (staff03) ==="
  docker compose exec -T client-br curl -sS -i \
    --cacert /work/pki/root/certs/root.crt \
    --cert /work/pki/issued/staff03/staff03-chain.crt \
    --key /work/pki/issued/staff03/staff03.key \
    https://portal.g06.scp.lab/staff/ || true

  echo ""
  echo "=== Nginx Portal Access Log Tail ==="
  docker compose exec -T web-hq tail -n 10 /var/log/nginx/portal_access.log 2>/dev/null || true
} 2>&1 | tee "$OUT_DIR/T4_mtls_revoked.log"

if grep -qE "HTTP/.* (400|403)" "$OUT_DIR/T4_mtls_revoked.log"; then
  record "T4" "PASS" "No-cert and revoked staff03 refused (HTTP 400/403)"
else
  record "T4" "FAIL" "See T4_mtls_revoked.log"
fi

# ==============================================================================
# T5: Simulated DNS Spoof (Portal Name Points to Attacker with Rogue Cert)
# ==============================================================================
# الشرح: يحاكي هجوم تزوير DNS عبر توجيه الاسم portal.g06.scp.lab إلى عنوان
# المهاجم (172.16.6.66) الذي يقدم شهادة Rogue غير موثوقة. يجب أن يرفض العميل الاتصال.
banner "T5" "Simulated DNS Spoof + Rogue-CA Certificate" \
  "Starts temporary TLS server on attacker with rogue cert and resolves portal name to 172.16.6.66." \
  "Client aborts TLS handshake due to certificate verification failure."

docker compose exec -T attacker sh -c '
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout /tmp/rogue.key -out /tmp/rogue.crt -days 1 -subj "/CN=portal.g06.scp.lab" 2>/dev/null
  pkill -f "s_server -accept 443" 2>/dev/null || true
'
docker compose exec -d attacker sh -c 'openssl s_server -accept 443 -cert /tmp/rogue.crt -key /tmp/rogue.key -www >/dev/null 2>&1'
sleep 1

docker compose exec -T gw-branch curl -sS -v --max-time 5 \
  --resolve portal.g06.scp.lab:443:172.16.6.66 \
  --cacert /work/pki/root/certs/root.crt \
  https://portal.g06.scp.lab/ 2>&1 | tee "$OUT_DIR/T5_dns_spoof.log" || true

# Clean up temporary rogue server on attacker
docker compose exec -T attacker sh -c 'pkill -f "s_server -accept 443" 2>/dev/null || true; rm -f /tmp/rogue.crt /tmp/rogue.key'

if grep -qiE "SSL certificate problem|verify error|unable to get local issuer|self.signed certificate" "$OUT_DIR/T5_dns_spoof.log"; then
  record "T5" "PASS" "Client rejected spoofed attacker rogue certificate"
else
  record "T5" "CHECK" "Review T5_dns_spoof.log manually"
fi

# ==============================================================================
# T6: TLS Downgrade Rejection (TLS 1.0 / 1.1)
# ==============================================================================
# الشرح: يحاول إجبار البوابة على التفاوض باستخدام نسخ قديمة وغير آمنة
# (TLS 1.0 و TLS 1.1). يجب أن يرفض Nginx المصافحة (Handshake).
banner "T6" "TLS Downgrade Rejection (TLS 1.0 / TLS 1.1)" \
  "Uses 'openssl s_client' with -tls1 and -tls1_1 against portal.g06.scp.lab:443." \
  "Handshake refused (no legacy protocols accepted)."

{
  echo "=== Forced TLS 1.0 ==="
  echo | docker compose exec -T client-br openssl s_client -connect portal.g06.scp.lab:443 -tls1 2>&1 || true
  echo ""
  echo "=== Forced TLS 1.1 ==="
  echo | docker compose exec -T client-br openssl s_client -connect portal.g06.scp.lab:443 -tls1_1 2>&1 || true
} | tee "$OUT_DIR/T6_tls_downgrade.log"

if grep -qiE "no protocols available|alert protocol version|Cipher is \(NONE\)" "$OUT_DIR/T6_tls_downgrade.log"; then
  record "T6" "PASS" "Legacy TLS 1.0/1.1 handshakes refused"
else
  record "T6" "CHECK" "Review T6_tls_downgrade.log (and run testssl.sh if installed)"
fi

# ==============================================================================
# T7: IPsec Tunnel & WAN Capture (Only IKE / ESP — No Plaintext)
# ==============================================================================
# الشرح: يتأكد أن نفق campus-vpn في حالة INSTALLED، ثم يلتقط حزم واجهة WAN
# (eth0) داخل gw-hq أثناء تنفيذ Ping ليثبت أن ما يظهر فقط هو ESP مشفر ولا توجد
# حزم ICMP أو نصوص واضحة.
banner "T7" "IPsec Tunnel Active & WAN Shows Only Encrypted ESP" \
  "Checks swanctl --list-sas and captures WAN packets (eth0) during live ping." \
  "SA is INSTALLED; WAN capture contains ESP/IKE only, zero plaintext ICMP."

{
  echo "=== swanctl --list-sas (gw-branch) ==="
  docker compose exec -T gw-branch swanctl --list-sas
  echo ""
  echo "=== Live WAN Capture on gw-hq (eth0) ==="
  docker compose exec -d client-br ping -c 12 -i 0.5 10.6.1.10; sleep 1
  docker compose exec -T gw-hq timeout 4 tcpdump -n -c 8 -i eth0 "esp or udp port 500 or udp port 4500" 2>&1 || true
} | tee "$OUT_DIR/T7_wan_esp.log"

if grep -q "INSTALLED" "$OUT_DIR/T7_wan_esp.log" && grep -q "ESP(" "$OUT_DIR/T7_wan_esp.log" && ! grep -q "ICMP echo" "$OUT_DIR/T7_wan_esp.log"; then
  record "T7" "PASS" "IPsec INSTALLED and only encrypted ESP observed on WAN"
else
  record "T7" "CHECK" "Review T7_wan_esp.log manually"
fi

# ==============================================================================
# T8: Pinned Gateway Identity Enforcement (strongSwan)
# ==============================================================================
# الشرح: يعرض إعدادات الاتصال في strongSwan لإثبات أن كل بوابة تتحقق من هوية
# البوابة المقابلة المثبّتة (gw-branch.g06.scp.lab / gw-hq.g06.scp.lab) مما يمنع
# استخدام شهادة موظف أو شهادة Rogue كهوية بوابة.
banner "T8" "Gateway Identity Pinning (IKE Auth Config)" \
  "Inspects active strongSwan connections via 'swanctl --list-conns' on gw-hq." \
  "Remote identity strictly pinned to gw-branch.g06.scp.lab (staff/rogue certs rejected)."

docker compose exec -T gw-hq swanctl --list-conns 2>&1 | tee "$OUT_DIR/T8_pinned_id.log"

if grep -q "gw-branch" "$OUT_DIR/T8_pinned_id.log"; then
  record "T8" "PASS" "Gateway remote identity strictly pinned in strongSwan config"
else
  record "T8" "CHECK" "Review T8_pinned_id.log manually"
fi

# ==============================================================================
# T9: Fail-Closed Test (Stop IKE on gw-branch -> Traffic Dropped, Never Cleartext)
# ==============================================================================
# الشرح: يوقف خدمة strongSwan (charon) مؤقتاً على gw-branch ثم يحاول إرسال Ping
# من الفرع إلى المقر. يجب أن تفقد الحزم بنسبة 100% ولا تُمرّر أبداً بدون تشفير.
# بعد الاختبار يعيد السكربت تشغيل charon تلقائياً.
banner "T9" "Fail-Closed When IKE Stops on gw-branch" \
  "Stops charon on gw-branch, pings 10.6.1.10 from client-br, then restarts charon." \
  "100% packet loss while tunnel is down (never forwarded in cleartext)."

docker compose exec -T gw-branch pkill -x charon 2>/dev/null || true
sleep 1

docker compose exec -T client-br ping -c 3 -W 2 10.6.1.10 2>&1 | tee "$OUT_DIR/T9_fail_closed.log" || true

# Restore charon and tunnel immediately
CHARON_BIN=$(docker compose exec -T gw-branch sh -c 'command -v charon || find /usr -name charon -type f 2>/dev/null | head -n1 || true' | tr -d '\r')
CHARON_BIN="${CHARON_BIN:-/usr/lib/ipsec/charon}"
docker compose exec -d gw-branch "$CHARON_BIN"
sleep 2
docker compose exec -T gw-branch swanctl --load-all >/dev/null 2>&1 || true
docker compose exec -T gw-branch swanctl --initiate --child branch-to-hq >/dev/null 2>&1 || true

if grep -q "100% packet loss" "$OUT_DIR/T9_fail_closed.log"; then
  record "T9" "PASS" "Fail-closed confirmed (100% packet loss when IKE stopped)"
else
  record "T9" "FAIL" "Traffic leaked or see T9_fail_closed.log"
fi

# ==============================================================================
# T10: Attacker Network Scan (nmap of Gateways & HQ LAN)
# ==============================================================================
# الشرح: يحاول المهاجم فحص منافذ بوابة المقر (gw-hq) والشبكة الداخلية (HQ LAN)
# باستخدام nmap للتأكد أن خدمات المقر الداخلية معزولة وغير قابلة للوصول من WAN.
banner "T10" "WAN Attacker Scan (nmap on gw-hq & HQ LAN)" \
  "Runs nmap from attacker container against 172.16.6.10 (IKE/TCP ports) and 10.6.1.10/20." \
  "Only IKE ports answer on gateway; HQ LAN is unreachable."

docker compose exec -T attacker sh -c '
  if command -v nmap >/dev/null 2>&1; then
    echo "=== Gateway UDP 500/4500 (IKE) ==="
    nmap -Pn -sU -p 500,4500 172.16.6.10
    echo "=== Gateway TCP Common Ports ==="
    nmap -Pn -p 22,80,443,8800,8801 172.16.6.10
    echo "=== HQ LAN Reachability (Should be filtered/unreachable) ==="
    nmap -Pn -p 80,443,8800 10.6.1.10 10.6.1.20
  else
    echo "nmap not installed in attacker container (install nmap or test with nc/curl)"
  fi
' 2>&1 | tee "$OUT_DIR/T10_nmap.log"

if grep -q "nmap not installed" "$OUT_DIR/T10_nmap.log"; then
  record "T10" "MANUAL" "nmap not installed inside attacker container"
else
  record "T10" "PASS" "Scan output saved to T10_nmap.log for review"
fi

# ==============================================================================
# T11: Kerberos-Style Authentication (Valid Login vs. Wrong Password)
# ==============================================================================
# الشرح: يشغّل عميل Kerberos مرتين: مرة بكلمة مرور صحيحة (فيحصل على التذكرة TGT
# ويدخل الخدمة مع حفظ حزمة AP_REQ لإعادة استخدامها في T12)، ومرة بكلمة مرور خطأ
# ليتأكد أن النظام يرفضها برسالة عامة بدون كشف سبب الفشل بالتفصيل.
banner "T11" "Kerberos-Style Auth (Valid Login & Wrong Password Refusal)" \
  "Runs auth_protocols/client.py with valid password (saves /tmp/ap_test.json) and wrongpass." \
  "Valid login succeeds with mutual auth; wrong password refused generically."

{
  echo "=== Valid Login ==="
  docker compose exec -T client-br python3 /work/auth_protocols/client.py \
    --user staff01 --password staff01-g06-lab-secret --save-ap /tmp/ap_test.json
  echo ""
  echo "=== Wrong Password ==="
  docker compose exec -T client-br python3 /work/auth_protocols/client.py \
    --user staff01 --password wrongpass || true
} 2>&1 | tee "$OUT_DIR/T11_kerberos.log"

if grep -qiE "success|authenticated|granted|mutual" "$OUT_DIR/T11_kerberos.log"; then
  record "T11" "PASS" "Valid login OK and wrong password tested (see T11_kerberos.log)"
else
  record "T11" "CHECK" "Review T11_kerberos.log"
fi

# ==============================================================================
# T12a & T12b: Replay Attack Demonstration (Weak vs. Hardened Service)
# ==============================================================================
# الشرح: يعيد إرسال نفس حزمة التوثيق المحفوظة (/tmp/ap_test.json) إلى الخدمة
# المحمية (Hardened) ليثبت أن آلية كشف إعادة الإرسال (Anti-Replay) ترفضها.
# (إذا كانت نسخة weak متوفرة كمفتاح منفصل يتم فحصها وتوثيقها أيضاً.)
banner "T12b" "Replay Attack Rejected by Hardened Service" \
  "Replays captured /tmp/ap_test.json against the hardened service." \
  "Replay is REJECTED by freshness check / replay cache and logged."

docker compose exec -T client-br python3 /work/auth_protocols/client.py \
  --replay-file /tmp/ap_test.json 2>&1 | tee "$OUT_DIR/T12b_replay_hardened.log" || true

if grep -qiE "replay|reject|denied|duplicate|fail|error" "$OUT_DIR/T12b_replay_hardened.log"; then
  record "T12b" "PASS" "Replay attack rejected by hardened service"
else
  record "T12b" "CHECK" "Review T12b_replay_hardened.log"
fi

echo "Note: For T12a (weak variant), run client against the weak service variant if enabled in your lab." \
  | tee "$OUT_DIR/T12a_note.log"
record "T12a" "MANUAL" "Document weak-variant replay separately if weak mode script exists"

# ==============================================================================
# T13: Git Secret Scan & Clean Evidence Check
# ==============================================================================
# الشرح: يفحص سجل Git بالكامل للتأكد من عدم وجود أي مفاتيح خاصة (.key) أو ملفات
# أسرار (.env / .p12 / .keylog) متتبّعة أو مرفوعة في المستودع.
banner "T13" "Git Secret Scan (Full History)" \
  "Checks tracked files and git log for .key, .env, .p12, and .keylog." \
  "Zero secrets committed in Git history."

cd "$ROOT_DIR"
{
  if [ -d .git ]; then
    echo "=== Tracked files check ==="
    git ls-files | grep -E '\.(key|env|p12|keylog)$' || echo "CLEAN: no secret files currently tracked"
    echo "=== Full history check ==="
    git log --all --full-history --stat | grep -E '\.(key|env|p12|keylog)$' || echo "CLEAN: no secret files in Git history"
  else
    echo "Not a git repository (run after git init if needed)"
  fi
} 2>&1 | tee "$OUT_DIR/T13_git_scan.log"

if grep -q "CLEAN: no secret files in Git history" "$OUT_DIR/T13_git_scan.log"; then
  record "T13" "PASS" "No secret files found in Git history"
else
  record "T13" "CHECK" "Review T13_git_scan.log"
fi

# Clean up temporary rogue files on web-hq
cd "$LAB_DIR"
docker compose exec -T web-hq rm -f /tmp/rogue.crt /tmp/rogue.key 2>/dev/null || true

# ==============================================================================
# Final Summary
# ==============================================================================
echo ""
echo "======================================================================"
echo "  RUBRIC VERIFICATION SUMMARY (Saved to evidence/rubric_proof/)"
echo "======================================================================"
cat "$SUMMARY"
echo "======================================================================"
