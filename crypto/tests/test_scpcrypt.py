#!/usr/bin/env python3
"""Known-answer tests (RFC 4231, RFC 8032) and tamper tests for scpcrypt."""
import hashlib
import hmac
import os
import unittest
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature, InvalidTag


class TestSCPCrypto(unittest.TestCase):
    def test_rfc4231_hmac_sha256_case1(self):
        key = bytes.fromhex("0b" * 20)
        data = b"Hi There"
        expected = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        self.assertEqual(hmac.new(key, data, hashlib.sha256).hexdigest(), expected)

    def test_rfc8032_ed25519_test1(self):
        priv_bytes = bytes.fromhex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
        )
        expected_pub = bytes.fromhex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        )
        expected_sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        priv = ed25519.Ed25519PrivateKey.from_private_bytes(priv_bytes)
        pub = priv.public_key()
        self.assertEqual(pub.public_bytes_raw(), expected_pub)
        sig = priv.sign(b"")
        self.assertEqual(sig, expected_sig)
        pub.verify(sig, b"")

    def test_tamper_ed25519(self):
        priv = ed25519.Ed25519PrivateKey.generate()
        msg = b"AABU Group 06 authentic message"
        sig = bytearray(priv.sign(msg))
        sig[0] ^= 0x01
        with self.assertRaises(InvalidSignature):
            priv.public_key().verify(bytes(sig), msg)

    def test_tamper_aes_gcm(self):
        key = os.urandom(32)
        nonce = os.urandom(12)
        ct = bytearray(AESGCM(key).encrypt(nonce, b"secret payload", b"hdr"))
        ct[-1] ^= 0xFF
        with self.assertRaises(InvalidTag):
            AESGCM(key).decrypt(nonce, bytes(ct), b"hdr")


if __name__ == "__main__":
    unittest.main(verbosity=2)
