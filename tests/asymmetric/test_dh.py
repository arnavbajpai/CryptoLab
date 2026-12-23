import unittest

from cryptolab.asymmetric import dh
from cryptolab.pki import FFDHE2048


class DhTests(unittest.TestCase):
    def test_shared_key(self):
        root, secret = dh.generate_keypair(FFDHE2048)
        server, private = dh.generate_keypair(FFDHE2048)
        self.assertEqual(
            dh.derive_shared_key(secret, server), dh.derive_shared_key(private, root)
        )
        with self.assertRaises(ValueError):
            dh.generate_parameters(bits=2)
