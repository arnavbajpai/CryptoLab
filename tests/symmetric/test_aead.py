import unittest

from cryptolab.symmetric import aead

KEY = bytes(range(48))


class AeadTests(unittest.TestCase):
    def test_authentication(self):
        opts = {"iv": bytes(8), "associated_data": b"header", "rounds": 4}
        _, _, ct, tag = aead.encrypt_etm(KEY, b"hello", **opts)
        self.assertEqual(aead.decrypt_etm(KEY, ct, tag, **opts), b"hello")
        self.assertIsNone(aead.decrypt_etm(KEY, ct, tag[:-1], **opts))
        _, _, ct = aead.encrypt_mte(KEY, b"hello", **opts)
        self.assertEqual(aead.decrypt_mte(KEY, ct, **opts), b"hello")
        self.assertIsNone(aead.decrypt_mte(KEY, bytes([ct[0] ^ 1]) + ct[1:], **opts))

    def test_invalid_lengths(self):
        for key, header in [(KEY, b"x" * 16), (KEY[:-1], b"")]:
            with self.assertRaises(ValueError):
                aead.encrypt_etm(
                    key, b"x", iv=bytes(8), associated_data=header, rounds=4
                )
