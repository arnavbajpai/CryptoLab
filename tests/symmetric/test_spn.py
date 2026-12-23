import unittest

from cryptolab import hashing

OPTIONS = {"sbox": hashing.AES_SBOX, "rounds": 4}
KEY = bytes(range(48))


class SpnTests(unittest.TestCase):
    def test_block_regression(self):
        from cryptolab import decrypt_block, encrypt_block

        block = bytes.fromhex("c8b32d307698c9f79d1c57fc7af97d80")
        self.assertEqual(encrypt_block(KEY[:16], bytes(16), **OPTIONS), block)
        self.assertEqual(decrypt_block(KEY[:16], block, **OPTIONS), bytes(16))
        with self.assertRaises(ValueError):
            encrypt_block(KEY[:16], b"", **OPTIONS)
