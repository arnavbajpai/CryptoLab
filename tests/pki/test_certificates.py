import unittest

from cryptolab import pki
from cryptolab.asymmetric import dh, schnorr
from cryptolab.pki import FFDHE2048


class CertificatesTests(unittest.TestCase):
    def test_certificates(self):
        root, secret = schnorr.generate_keypair(FFDHE2048)
        server, _ = dh.generate_keypair(FFDHE2048)
        cert = pki.issue_certificate(secret, "example.org", server, 100)
        self.assertTrue(
            pki.verify_certificate(cert, root, hostname="example.org", now=99)
        )
        self.assertFalse(
            pki.verify_certificate(cert, root, hostname="example.org", now=101)
        )
