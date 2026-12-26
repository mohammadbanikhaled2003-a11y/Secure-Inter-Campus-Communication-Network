#!/usr/bin/env python3
"""Kerberos-style Client — Group 06."""
import argparse
import base64
import hashlib
import json
import os
import secrets
import socket
import sys
import time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KDC_HOST, KDC_PORT = "10.6.1.20", 8800
SVC_HOST, SVC_PORT = "10.6.1.10", 8801


def aead_enc(key: bytes, obj: dict, aad: bytes = b"") -> str:
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, json.dumps(obj).encode(), aad)
    return base64.b64encode(nonce + ct).decode()


def aead_dec(key: bytes, token: str, aad: bytes = b"") -> dict:
    raw = base64.b64decode(token)
    return json.loads(AESGCM(key).decrypt(raw[:12], raw[12:], aad).decode())


def send_json(host: str, port: int, obj: dict) -> dict:
    with socket.create_connection((host, port), timeout=5) as s:
        s.sendall(json.dumps(obj).encode())
        return json.loads(s.recv(8192).decode())


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--user", default="staff01")
    p.add_argument("--password", default="staff01-g06-lab-secret")
    p.add_argument("--save-ap", help="Save AP_REQ JSON for replay test (T12a/T12b)")
    p.add_argument("--replay-file", help="Replay a captured AP_REQ JSON")
    args = p.parse_args()

    if args.replay_file:
        ap_req = json.loads(open(args.replay_file).read())
        resp = send_json(SVC_HOST, SVC_PORT, ap_req)
        print("REPLAY RESPONSE:", resp)
        sys.exit(0 if resp.get("status") == "OK" else 1)

    user_key = hashlib.sha256(args.password.encode()).digest()

    # 1. AS Exchange
    n1 = secrets.token_hex(8)
    as_rep = send_json(KDC_HOST, KDC_PORT, {"type": "AS_REQ", "user": args.user, "nonce": n1})
    if as_rep.get("status") != "OK":
        print("AS FAILED:", as_rep)
        sys.exit(1)
    try:
        as_inner = aead_dec(user_key, as_rep["enc"], b"AS_REP")
    except Exception:
        print("Authentication failed")
        sys.exit(1)
    assert as_inner["nonce"] == n1
    k_c_tgs = base64.b64decode(as_inner["k_c_tgs"])

    # 2. TGS Exchange
    n2 = secrets.token_hex(8)
    tgs_auth = aead_enc(k_c_tgs, {"user": args.user, "ts": int(time.time()), "nonce": n2}, b"TGS_AUTH")
    tgs_rep = send_json(KDC_HOST, KDC_PORT, {
        "type": "TGS_REQ",
        "tgt": as_rep["tgt"],
        "auth": tgs_auth,
        "service": "web-hq",
        "nonce": n2,
    })
    if tgs_rep.get("status") != "OK":
        print("TGS FAILED:", tgs_rep)
        sys.exit(1)
    tgs_inner = aead_dec(k_c_tgs, tgs_rep["enc"], b"TGS_REP")
    assert tgs_inner["nonce"] == n2
    k_c_s = base64.b64decode(tgs_inner["k_c_s"])

    # 3. AP Exchange (Mutual Authentication)
    ts = int(time.time())
    n3 = secrets.token_hex(8)
    ap_req = {
        "type": "AP_REQ",
        "ticket": tgs_rep["ticket"],
        "auth": aead_enc(k_c_s, {"user": args.user, "ts": ts, "nonce": n3}, b"AP_AUTH"),
    }
    if args.save_ap:
        open(args.save_ap, "w").write(json.dumps(ap_req))
    ap_rep = send_json(SVC_HOST, SVC_PORT, ap_req)
    if ap_rep.get("status") != "OK":
        print("AP FAILED:", ap_rep)
        sys.exit(1)
    ap_inner = aead_dec(k_c_s, ap_rep["enc"], b"AP_REP")
    assert ap_inner["ts"] == ts
    print("SUCCESS:", ap_rep["msg"])


if __name__ == "__main__":
    main()
