#!/usr/bin/env python3
"""AABU WAN Sniffer Dashboard (attacker:9000) — Live ESP traffic with Clear button."""
import json
import subprocess
import threading
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

PORT = 9000
PACKETS = deque(maxlen=40)

HTML_PAGE = """<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8">
  <title>جامعة آل البيت — رادار الـ WAN (نقطة التنصت)</title>
  <style>
    :root { --teal: #00B1C1; --gold: #FFDF00; --red: #ef4444; --bg: #071117; --card: #0d1d26; --border: #1b3a47; }
    * { box-sizing: border-box; }
    body { font-family: system-ui, "Segoe UI", sans-serif; background: var(--bg); color: #eef6f8; margin: 0; padding: 28px; }
    .wrap { max-width: 1020px; margin: 0 auto; }
    .head { display: flex; justify-content: space-between; align-items: center; border-bottom: 2px solid var(--red); padding-bottom: 14px; margin-bottom: 18px; flex-wrap: wrap; gap: 12px; }
    h1 { margin: 0; color: var(--red); font-size: 21px; }
    .sub { color: #8fb0ba; font-size: 13px; margin-top: 4px; }
    .controls { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .badge { padding: 6px 12px; border-radius: 999px; font-size: 12px; border: 1px solid var(--teal); color: var(--teal); background: rgba(0,177,193,0.1); font-family: monospace; }
    .btn-clear { padding: 7px 14px; border-radius: 8px; font-size: 13px; font-weight: 700; border: 1px solid var(--red); background: rgba(239,68,68,0.14); color: #fca5a5; cursor: pointer; font-family: inherit; transition: 0.15s; }
    .btn-clear:hover { background: var(--red); color: #fff; }
    .summary { background: var(--card); border: 1px solid var(--border); border-right: 4px solid var(--gold); border-radius: 10px; padding: 14px 18px; margin-bottom: 16px; font-size: 13px; line-height: 1.7; }
    pre { background: #04090d; border: 1px solid var(--border); border-radius: 12px; padding: 16px; direction: ltr; text-align: left; color: var(--gold); min-height: 360px; overflow-x: auto; font-size: 13px; line-height: 1.55; margin: 0; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="head">
      <div>
        <h1>رادار الشبكة الخارجية (WAN Sniffer) — 172.16.6.66</h1>
        <div class="sub">محاكاة متسلّل يتنصّت بين مباني جامعة آل البيت (172.16.6.20 ↔ 172.16.6.10)</div>
      </div>
      <div class="controls">
        <span class="badge" id="count">الحزم: 0</span>
        <span class="badge">تحديث كل ثانيتين</span>
        <button class="btn-clear" onclick="clearLog()">مسح السجل</button>
      </div>
    </div>
    <div class="summary">
      <strong>الخلاصة الأمنية:</strong> أثناء تفعيل نفق <code>campus-vpn</code>، لا يرى المتنصّت سوى حزم <code>ESP (AES_GCM_16-256)</code> المشفّرة — بدون عناوين داخلية (<code>10.6.x.x</code>) وبدون أي محتوى مقروء.
    </div>
    <pre id="feed">لا توجد حزم ملتقطة حتى الآن...</pre>
  </div>
  <script>
    async function tick() {
      try {
        const r = await fetch('/packets');
        const d = await r.json();
        document.getElementById('count').textContent = 'الحزم: ' + d.length;
        document.getElementById('feed').textContent = d.length ? d.join('\\n') : 'لا توجد حزم ملتقطة حتى الآن...';
      } catch (e) {}
    }

    async function clearLog() {
      try {
        await fetch('/clear', { method: 'POST' });
        document.getElementById('count').textContent = 'الحزم: 0';
        document.getElementById('feed').textContent = 'تم مسح السجل — بانتظار حزم جديدة...';
      } catch (e) {}
    }

    tick();
    setInterval(tick, 2000);
  </script>
</body>
</html>
"""


def sniffer():
    proc = subprocess.Popen(
        ["tcpdump", "-l", "-n", "-Q", "in", "-i", "eth0", "esp or udp port 500 or udp port 4500 or icmp"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    for line in proc.stdout:
        PACKETS.appendleft(line.rstrip())


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/packets":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(list(PACKETS)).encode())
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(HTML_PAGE.encode())

    def do_POST(self):
        if urlparse(self.path).path == "/clear":
            PACKETS.clear()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ok": true}')
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    threading.Thread(target=sniffer, daemon=True).start()
    print(f"[AABU WAN Monitor] Listening on 0.0.0.0:{PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
