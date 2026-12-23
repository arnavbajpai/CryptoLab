import unittest
from importlib.metadata import version

import cryptolab
from cryptolab import hashing, pki
from cryptolab.asymmetric import dh, schnorr
from cryptolab.authentication import mac
from cryptolab.pki import FFDHE2048
from cryptolab.post_quantum import lwe
from cryptolab.symmetric import aead, modes, otp
from cryptolab.utils import comparison, encoding, primality

OPTIONS = {"sbox": hashing.AES_SBOX, "rounds": 4}
KEY = bytes(range(48))


class LibraryTests(unittest.TestCase):
    def test_metadata(self):
        self.assertEqual(version("cryptolab"), cryptolab.__version__)

    def test_encoding(self):
        self.assertEqual(encoding.int_to_bytes(256), b"\x01\x00")
        self.assertEqual(encoding.bytes_to_int(b"\x01\x00"), 256)
        self.assertTrue(comparison.compare_tags(b"a", b"a"))
        self.assertFalse(comparison.compare_tags(b"a", b"b"))
        self.assertEqual(otp.decrypt(b"k", otp.encrypt(b"k", b"abc")), b"abc")

    def test_modes(self):
        for name, kwargs in [
            ("ecb", {}),
            ("cbc", {"iv": bytes(16)}),
            ("ctr", {"iv": bytes(8)}),
        ]:
            for length in (0, 1, 15, 16, 17, 32):
                with self.subTest(mode=name, length=length):
                    msg = bytes(range(length))
                    enc = getattr(modes, "encrypt_" + name)
                    dec = getattr(modes, "decrypt_" + name)
                    self.assertEqual(
                        dec(
                            KEY[:16],
                            enc(KEY[:16], msg, **OPTIONS, **kwargs),
                            **OPTIONS,
                            **kwargs,
                        ),
                        msg,
                    )

    def test_invalid_inputs(self):
        for data in [b"", b"x", bytes(16), bytes(15) + b"\x02", bytes([17]) * 32]:
            with self.assertRaises(ValueError):
                modes.pkcs7_unpad(data)
        with self.assertRaises(ValueError):
            modes.encrypt_ctr(KEY[:16], b"x", iv=b"", **OPTIONS)
        with self.assertRaises(ValueError):
            modes.encrypt_ecb(KEY, b"x", **OPTIONS)
        with self.assertRaises(ValueError):
            aead.encrypt_etm(
                KEY, b"x", iv=bytes(8), associated_data=bytes(16), rounds=4
            )

    def test_authentication(self):
        opts = {"iv": bytes(8), "associated_data": b"header", "rounds": 4}
        _, _, ct, tag = aead.encrypt_etm(KEY, b"hello", **opts)
        self.assertEqual(aead.decrypt_etm(KEY, ct, tag, **opts), b"hello")
        self.assertIsNone(aead.decrypt_etm(KEY, ct, tag[:-1], **opts))
        _, _, ct = aead.encrypt_mte(KEY, b"hello", **opts)
        self.assertEqual(aead.decrypt_mte(KEY, ct, **opts), b"hello")
        self.assertIsNone(aead.decrypt_mte(KEY, bytes([ct[0] ^ 1]) + ct[1:], **opts))
        tag = mac.pfmac(KEY[:16], b"hello", **OPTIONS)
        self.assertTrue(mac.verify_pfmac(KEY[:16], b"hello", tag, **OPTIONS))

    def test_keys_and_certificates(self):
        self.assertTrue(primality.is_probable_prime(101))
        self.assertFalse(primality.is_probable_prime(121))
        root, secret = schnorr.generate_keypair(FFDHE2048)
        server, private = dh.generate_keypair(FFDHE2048)
        self.assertEqual(
            dh.derive_shared_key(secret, server), dh.derive_shared_key(private, root)
        )
        cert = pki.issue_certificate(secret, "example.org", server, 100)
        self.assertTrue(
            pki.verify_certificate(cert, root, hostname="example.org", now=99)
        )
        self.assertFalse(
            pki.verify_certificate(cert, root, hostname="example.org", now=101)
        )

    def test_lwe(self):
        pub, priv = lwe.generate_keypair(lwe.LWEParameters(n=4, m=8))
        self.assertEqual(lwe.decrypt(priv, lwe.encrypt(pub, b"abc")), b"abc")
