import unittest

from cryptolab import hashing
from cryptolab.authentication import mac

OPTIONS = {"sbox": hashing.AES_SBOX, "rounds": 4}
KEY = bytes(range(48))


class MacTests(unittest.TestCase):
    def test_tags(self):
        for make, verify, key in [
            (mac.pfmac, mac.verify_pfmac, KEY[:16]),
            (mac.cmac, mac.verify_cmac, KEY[:32]),
        ]:
            tag = make(key, b"hello", **OPTIONS)
            self.assertTrue(verify(key, b"hello", tag, **OPTIONS))
            self.assertFalse(verify(key, b"hello", tag[:-1], **OPTIONS))
