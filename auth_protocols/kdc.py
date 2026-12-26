#!/usr/bin/env python3
"""Kerberos-style KDC (AS & TGS) — Group 06 (TCP 8800)."""
import base64
import hashlib
import json
import os
import socket
import time
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HOST = "0.0.0.0"
PORT = 8800

# Lab-only derived keys (never sent over the network)
USERS = {
    "staff01": hashlib.sha256(b"staff01-g06-lab-secret").digest(),
    "staff02": hashlib.sha256(b"staff02-g06-lab-secret").digest(),
}
TGS_KEY = hashlib.sha256(b"kdc-tgs-g06-master-key").digest()
SERVICE_KEY = hashlib.sha256(b"web-hq-service-g06-key").digest()


def aead_enc(key: bytes, obj: dict, aad: bytes = b"") -> str:
    nonce = os.urandom(12)
    pt = json.dumps(obj).encode()
    ct = AESGCM(key).encrypt(nonce, pt, aad)
    return base64.b64encode(nonce + ct).decode()


def aead_dec(key: bytes, token: str, aad: bytes = b"") -> dict:
    raw = base64.b64decode(token)
    pt = AESGCM(key).decrypt(raw[:12], raw[12:], aad)
    return json.loads(pt.decode())


def derive_session_key(seed: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(seed)


def handle_req(req: dict) -> dict:
    rtype = req.get("type")
    now = int(time.time())

    if rtype == "AS_REQ":
        user = req.get("user", "")
        nonce = req.get("nonce", "")
        if user not in USERS:
            return {"status": "ERROR", "msg": "Authentication failed"}
        k_c_tgs = derive_session_key(os.urandom(32), b"k-c-tgs")
        tgt = {
            "user": user,
            "k_c_tgs": base64.b64encode(k_c_tgs).decode(),
            "exp": now + 300,
        }
        reply_inner = {
            "k_c_tgs": base64.b64encode(k_c_tgs).decode(),
            "nonce": nonce,
            "exp": now + 300,
        }
        return {
            "status": "OK",
            "type": "AS_REP",
            "tgt": aead_enc(TGS_KEY, tgt, b"TGT"),
            "enc": aead_enc(USERS[user], reply_inner, b"AS_REP"),
        }

    if rtype == "TGS_REQ":
        nonce = req.get("nonce", "")
        service = req.get("service", "")
        if service != "web-hq":
            return {"status": "ERROR", "msg": "Unknown service"}
        try:
            tgt = aead_dec(TGS_KEY, req["tgt"], b"TGT")
            if tgt["exp"] < now:
                return {"status": "ERROR", "msg": "TGT expired"}
            k_c_tgs = base64.b64decode(tgt["k_c_tgs"])
            auth = aead_dec(k_c_tgs, req["auth"], b"TGS_AUTH")
            if auth["user"] != tgt["user"] or abs(now - auth["ts"]) > 30:
                return {"status": "ERROR", "msg": "Authenticator invalid/stale"}
        except Exception:
            return {"status": "ERROR", "msg": "TGS verification failed"}

        k_c_s = derive_session_key(os.urandom(32), b"k-c-s")
        st = {
            "user": tgt["user"],
            "service": service,
            "k_c_s": base64.b64encode(k_c_s).decode(),
            "exp": now + 300,
        }
        reply_inner = {
            "k_c_s": base64.b64encode(k_c_s).decode(),
            "service": service,
            "nonce": nonce,
            "exp": now + 300,
        }
        return {
            "status": "OK",
            "type": "TGS_REP",
            "ticket": aead_enc(SERVICE_KEY, st, b"ST"),
            "enc": aead_enc(k_c_tgs, reply_inner, b"TGS_REP"),
        }

    return {"status": "ERROR", "msg": "Unsupported request"}


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((HOST, PORT))
        s.listen(10)
        print(f"[KDC] Listening on {HOST}:{PORT}", flush=True)
        while True:
            conn, _ = s.accept()
            with conn:
                data = conn.recv(8192)
                if not data:
                    continue
                try:
                    resp = handle_req(json.loads(data.decode()))
                except Exception:
                    resp = {"status": "ERROR", "msg": "Bad request"}
                conn.sendall(json.dumps(resp).encode())


if __name__ == "__main__":
    main()
