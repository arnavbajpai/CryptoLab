import unittest

from cryptolab.post_quantum import lwe


class LweTests(unittest.TestCase):
    def test_lwe(self):
        pub, priv = lwe.generate_keypair(lwe.LWEParameters(n=4, m=8))
        self.assertEqual(lwe.decrypt(priv, lwe.encrypt(pub, b"abc")), b"abc")
