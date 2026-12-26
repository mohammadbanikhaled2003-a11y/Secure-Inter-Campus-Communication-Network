#!/usr/bin/env python3
"""Kerberos-protected Service — Group 06 (TCP 8801) with Replay Protection."""
import base64
import hashlib
import json
import os
import socket
import sys
import time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HOST = "0.0.0.0"
PORT = 8801
SERVICE_KEY = hashlib.sha256(b"web-hq-service-g06-key").digest()
REPLAY_WINDOW = 30
WEAK_MODE = "--weak" in sys.argv  # For T12a only

replay_cache = set()


def aead_enc(key: bytes, obj: dict, aad: bytes = b"") -> str:
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, json.dumps(obj).encode(), aad)
    return base64.b64encode(nonce + ct).decode()


def aead_dec(key: bytes, token: str, aad: bytes = b"") -> dict:
    raw = base64.b64decode(token)
    return json.loads(AESGCM(key).decrypt(raw[:12], raw[12:], aad).decode())


def handle_ap(req: dict) -> dict:
    now = int(time.time())
    try:
        st = aead_dec(SERVICE_KEY, req["ticket"], b"ST")
        if st["exp"] < now:
            return {"status": "ERROR", "msg": "Ticket expired"}
        k_c_s = base64.b64decode(st["k_c_s"])
        auth = aead_dec(k_c_s, req["auth"], b"AP_AUTH")
        if auth["user"] != st["user"]:
            return {"status": "ERROR", "msg": "Identity mismatch"}

        if not WEAK_MODE:
            ts = auth.get("ts", 0)
            nonce = auth.get("nonce", "")
            if abs(now - ts) > REPLAY_WINDOW:
                print(f"[SERVICE] REJECTED stale authenticator user={st['user']} ts={ts}", flush=True)
                return {"status": "ERROR", "msg": "Authenticator outside freshness window"}
            cache_key = (st["user"], ts, nonce)
            if cache_key in replay_cache:
                print(f"[SERVICE] REJECTED REPLAY user={st['user']} nonce={nonce}", flush=True)
                return {"status": "ERROR", "msg": "Replay detected"}
            replay_cache.add(cache_key)

        ap_rep = {"ts": auth.get("ts", 0), "server_confirm": "web-hq-ok"}
        print(f"[SERVICE] ACCEPTED user={st['user']} weak_mode={WEAK_MODE}", flush=True)
        return {
            "status": "OK",
            "msg": f"Welcome {st['user']} (mutual auth confirmed)",
            "enc": aead_enc(k_c_s, ap_rep, b"AP_REP"),
        }
    except Exception:
        return {"status": "ERROR", "msg": "Service verification failed"}


def main():
    mode = "WEAK (no replay/freshness check)" if WEAK_MODE else "HARDENED"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((HOST, PORT))
        s.listen(10)
        print(f"[SERVICE] Listening on {HOST}:{PORT} [{mode}]", flush=True)
        while True:
            conn, _ = s.accept()
            with conn:
                data = conn.recv(8192)
                if not data:
                    continue
                try:
                    resp = handle_ap(json.loads(data.decode()))
                except Exception:
                    resp = {"status": "ERROR", "msg": "Bad request"}
                conn.sendall(json.dumps(resp).encode())


if __name__ == "__main__":
    main()
