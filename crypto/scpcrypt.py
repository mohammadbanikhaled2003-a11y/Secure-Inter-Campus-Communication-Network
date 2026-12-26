#!/usr/bin/env python3
"""SCP Cryptographic Message Tool (Group 06)."""
import argparse
import hashlib
import hmac
import os
import sys
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def cmd_mac(args):
    key = bytes.fromhex(args.key)
    msg = open(args.infile, "rb").read()
    tag = hmac.new(key, msg, hashlib.sha256).digest()
    if args.verify:
        expected = bytes.fromhex(args.verify)
        if hmac.compare_digest(tag, expected):
            print("MAC OK")
            return 0
        print("MAC FAILED", file=sys.stderr)
        return 1
    print(tag.hex())
    return 0


def cmd_keygen(args):
    priv = ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key()
    open(args.priv, "wb").write(
        priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    os.chmod(args.priv, 0o600)
    open(args.pub, "wb").write(
        pub.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    print(f"Generated Ed25519 keypair: {args.priv}, {args.pub}")


def cmd_sign(args):
    priv = serialization.load_pem_private_key(open(args.key, "rb").read(), password=None)
    msg = open(args.infile, "rb").read()
    sig = priv.sign(msg)
    open(args.sig, "wb").write(sig)
    print(f"Signed -> {args.sig}")


def cmd_verify(args):
    pub = serialization.load_pem_public_key(open(args.key, "rb").read())
    msg = open(args.infile, "rb").read()
    sig = open(args.sig, "rb").read()
    try:
        pub.verify(sig, msg)
        print("SIGNATURE OK")
        return 0
    except Exception:
        print("SIGNATURE FAILED", file=sys.stderr)
        return 1


def cmd_encrypt(args):
    key = bytes.fromhex(args.key)
    aad = args.aad.encode() if args.aad else b""
    nonce = os.urandom(12)
    pt = open(args.infile, "rb").read()
    ct = AESGCM(key).encrypt(nonce, pt, aad)
    open(args.outfile, "wb").write(nonce + ct)
    print(f"Encrypted -> {args.outfile}")


def cmd_decrypt(args):
    key = bytes.fromhex(args.key)
    aad = args.aad.encode() if args.aad else b""
    data = open(args.infile, "rb").read()
    nonce, ct = data[:12], data[12:]
    try:
        pt = AESGCM(key).decrypt(nonce, ct, aad)
    except Exception:
        print("DECRYPT/AUTH FAILED", file=sys.stderr)
        return 1
    open(args.outfile, "wb").write(pt)
    print(f"Decrypted -> {args.outfile}")
    return 0


def cmd_ecdh(_args):
    a_priv, b_priv = x25519.X25519PrivateKey.generate(), x25519.X25519PrivateKey.generate()
    s1 = a_priv.exchange(b_priv.public_key())
    s2 = b_priv.exchange(a_priv.public_key())
    k1 = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"scp-g06-ecdh").derive(s1)
    k2 = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"scp-g06-ecdh").derive(s2)
    assert hmac.compare_digest(k1, k2)
    print(f"ECDH X25519 shared key derived (HKDF-SHA256): {k1.hex()}")


def main():
    p = argparse.ArgumentParser(description="scpcrypt - Group 06")
    sub = p.add_subparsers(dest="cmd", required=True)

    pm = sub.add_parser("mac")
    pm.add_argument("--key", required=True)
    pm.add_argument("--in", dest="infile", required=True)
    pm.add_argument("--verify")
    pm.set_defaults(func=cmd_mac)

    pk = sub.add_parser("keygen")
    pk.add_argument("--priv", required=True)
    pk.add_argument("--pub", required=True)
    pk.set_defaults(func=cmd_keygen)

    ps = sub.add_parser("sign")
    ps.add_argument("--key", required=True)
    ps.add_argument("--in", dest="infile", required=True)
    ps.add_argument("--sig", required=True)
    ps.set_defaults(func=cmd_sign)

    pv = sub.add_parser("verify")
    pv.add_argument("--key", required=True)
    pv.add_argument("--in", dest="infile", required=True)
    pv.add_argument("--sig", required=True)
    pv.set_defaults(func=cmd_verify)

    pe = sub.add_parser("encrypt")
    pe.add_argument("--key", required=True)
    pe.add_argument("--in", dest="infile", required=True)
    pe.add_argument("--out", dest="outfile", required=True)
    pe.add_argument("--aad", default="")
    pe.set_defaults(func=cmd_encrypt)

    pd = sub.add_parser("decrypt")
    pd.add_argument("--key", required=True)
    pd.add_argument("--in", dest="infile", required=True)
    pd.add_argument("--out", dest="outfile", required=True)
    pd.add_argument("--aad", default="")
    pd.set_defaults(func=cmd_decrypt)

    px = sub.add_parser("ecdh")
    px.set_defaults(func=cmd_ecdh)

    args = p.parse_args()
    sys.exit(args.func(args) or 0)


if __name__ == "__main__":
    main()
