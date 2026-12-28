#!/usr/bin/env python3
"""AABU Branch Campus Portal (client-br:8080) — Live Security Demo."""
import json
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

PORT = 8080

HTML_PAGE = """<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8">
  <title>جامعة آل البيت — بوابة الفرع (العمليات الأمنية)</title>
  <style>
    :root { --teal: #00B1C1; --gold: #FFDF00; --bg: #071117; --card: #0d1d26; --border: #1b3a47; --text: #eef6f8; --muted: #8fb0ba; --red: #ef4444; }
    * { box-sizing: border-box; }
    body { font-family: system-ui, "Segoe UI", Tahoma, sans-serif; background: radial-gradient(circle at top left, #0e2a36, var(--bg) 60%); color: var(--text); margin: 0; padding: 0; min-height: 100vh; }
    header { background: rgba(7, 17, 23, 0.92); border-bottom: 2px solid var(--gold); padding: 16px 32px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }
    .brand { display: flex; align-items: center; gap: 12px; }
    .seal { width: 42px; height: 42px; border-radius: 50%; border: 2px solid var(--teal); color: var(--gold); display: grid; place-items: center; font-weight: 800; font-size: 12px; }
    .brand h1 { margin: 0; font-size: 18px; }
    .brand small { color: var(--teal); font-size: 12px; }
    .links a { color: var(--gold); text-decoration: none; font-size: 13px; margin-right: 16px; border: 1px solid rgba(255,223,0,0.4); padding: 6px 12px; border-radius: 8px; }
    main { max-width: 1080px; margin: 28px auto; padding: 0 24px 40px; }
    .route { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 14px 18px; margin-bottom: 20px; font-size: 13px; color: var(--muted); }
    .route code { color: var(--gold); font-family: monospace; }
    .section-title { color: var(--teal); font-size: 14px; font-weight: 700; margin: 18px 0 10px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 12px; }
    button { background: var(--card); color: var(--text); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; cursor: pointer; text-align: right; transition: 0.15s; font-family: inherit; }
    button:hover { border-color: var(--teal); transform: translateY(-1px); background: #102633; }
    button.danger:hover { border-color: var(--red); background: #261216; }
    button .tag { font-family: monospace; color: var(--gold); font-size: 11px; margin-bottom: 5px; display: block; }
    button .title { font-weight: 700; font-size: 14px; }
    .term-wrap { margin-top: 22px; background: #050b0f; border: 1px solid var(--border); border-radius: 12px; overflow: hidden; }
    .term-head { background: #0a171f; padding: 10px 16px; display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--border); font-size: 13px; }
    .status { font-family: monospace; font-size: 12px; padding: 3px 10px; border-radius: 999px; background: rgba(0,177,193,0.15); color: var(--teal); }
    pre { margin: 0; padding: 16px; direction: ltr; text-align: left; overflow-x: auto; min-height: 220px; color: #7ee787; white-space: pre-wrap; font-size: 13px; line-height: 1.5; }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <div class="seal">AABU</div>
      <div>
        <h1>بوابة كلية تكنولوجيا المعلومات — الفرع</h1>
        <small>client-br (10.6.2.10) • لوحة اختبار التواصل الأمني مع رئاسة الجامعة</small>
      </div>
    </div>
    <div class="links">
      <a href="https://127.0.0.1:8443/" target="_blank">بوابة المقر الرئيسي (8443)</a>
      <a href="http://127.0.0.1:9000/" target="_blank">رادار الـ WAN (9000)</a>
    </div>
  </header>
  <main>
    <div class="route">
      مسار الاتصال الحي: <code>10.6.2.10 (client-br)</code> → <code>gw-branch (172.16.6.20)</code> ⇄ <code>ESP AES-GCM-256</code> ⇄ <code>gw-hq (172.16.6.10)</code> → <code>10.6.1.10 (web-hq)</code> / <code>10.6.1.20 (KDC)</code>
    </div>

    <div class="section-title">1. نفق الشبكة (IPsec — مقارنة الداخل والخارج)</div>
    <div class="grid">
      <button onclick="run('ping')"><span class="tag">IPsec Tunnel</span><span class="title">اختبار Ping إلى رئاسة الجامعة</span></button>
      <button onclick="run('lan_sniff')"><span class="tag">Inside LAN (Clear)</span><span class="title">عرض ICMP الصريح داخل eth0</span></button>
    </div>

    <div class="section-title">2. بوابة الموظفين (TLS 1.3 + mTLS + CRL)</div>
    <div class="grid">
      <button onclick="run('mtls_ok')"><span class="tag">Valid Cert • 200 OK</span><span class="title">دخول /staff/ بشهادة staff01</span></button>
      <button class="danger" onclick="run('mtls_revoked')"><span class="tag">Revoked Cert • CRL Block</span><span class="title">تجربة شهادة staff03 الملغاة</span></button>
    </div>

    <div class="section-title">3. خادم الهوية المركزي (Kerberos AS→TGS→AP)</div>
    <div class="grid">
      <button onclick="run('krb_login')"><span class="tag">Kerberos Auth</span><span class="title">تسجيل دخول موظف (staff01)</span></button>
      <button class="danger" onclick="run('krb_wrong')"><span class="tag">Auth Failure</span><span class="title">تجربة كلمة مرور خاطئة</span></button>
      <button class="danger" onclick="run('krb_replay')"><span class="tag">Anti-Replay T12b</span><span class="title">محاكاة هجمة Replay Attack</span></button>
    </div>

    <div class="term-wrap">
      <div class="term-head">
        <span>مخرج التنفيذ الحي من الكونتينر</span>
        <span class="status" id="st">جاهز</span>
      </div>
      <pre id="out">اضغط على أي زر لإرسال طلب حقيقي عبر نفق IPsec...</pre>
    </div>
  </main>
  <script>
    async function run(action) {
      const out = document.getElementById('out');
      const st = document.getElementById('st');
      st.textContent = 'جاري التنفيذ...';
      out.style.color = '#8fb0ba';
      out.textContent = 'جاري إرسال الطلب عبر الشبكة...';
      try {
        const res = await fetch('/api/' + action);
        const data = await res.json();
        st.textContent = data.ok ? 'PASS (exit 0)' : 'BLOCKED / FAIL (exit ' + data.code + ')';
        st.style.color = data.ok ? '#00B1C1' : '#ef4444';
        out.style.color = data.ok ? '#7ee787' : '#ff9b96';
        out.textContent = '$ ' + data.cmd + '\\n\\n' + data.output;
      } catch (e) {
        st.textContent = 'ERROR';
        out.style.color = '#ff7b72';
        out.textContent = 'Error: ' + e;
      }
    }
  </script>
</body>
</html>
"""

COMMANDS = {
    "ping": "ping -c 3 10.6.1.10",
    "lan_sniff": "sh -c '(ping -c 2 -i 0.3 10.6.1.10 >/dev/null 2>&1 &) ; timeout 2 tcpdump -l -n -c 4 -i eth0 icmp 2>&1'",
    "mtls_ok": "curl -sS -i --cacert /work/pki/root/certs/root.crt --cert /work/pki/issued/staff01/staff01.crt --key /work/pki/issued/staff01/staff01.key https://portal.g06.scp.lab/staff/",
    "mtls_revoked": "curl -sS -i --cacert /work/pki/root/certs/root.crt --cert /work/pki/issued/staff03/staff03.crt --key /work/pki/issued/staff03/staff03.key https://portal.g06.scp.lab/staff/",
    "krb_login": "python3 /work/auth_protocols/client.py --save-ap /tmp/demo_ap.json",
    "krb_wrong": "python3 /work/auth_protocols/client.py --password wrongpass",
    "krb_replay": "python3 /work/auth_protocols/client.py --replay-file /tmp/demo_ap.json",
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(HTML_PAGE.encode())
            return

        if path.startswith("/api/"):
            action = path.split("/api/", 1)[1]
            cmd = COMMANDS.get(action)
            if not cmd:
                self.send_response(404)
                self.end_headers()
                return
            proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=12)
            out = (proc.stdout + proc.stderr).strip()
            payload = json.dumps({
                "ok": proc.returncode == 0,
                "code": proc.returncode,
                "cmd": cmd,
                "output": out,
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(payload)
            return

        self.send_response(404)
        self.end_headers()

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    print(f"[AABU Branch Portal] Listening on 0.0.0.0:{PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
