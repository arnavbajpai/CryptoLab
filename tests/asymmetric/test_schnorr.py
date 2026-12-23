import unittest

from cryptolab import FFDHE2048, SchnorrSignature, generate_schnorr_keypair, verify


class SchnorrTests(unittest.TestCase):
    def test_invalid_signature_fields(self):
        public, _ = generate_schnorr_keypair(FFDHE2048)
        for signature in (SchnorrSignature(0, 1), SchnorrSignature(2, -1)):
            self.assertFalse(verify(public, b"message", signature))
