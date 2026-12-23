import unittest

from cryptolab.symmetric import otp


class OtpTests(unittest.TestCase):
    def test_repeating_key(self):
        self.assertEqual(otp.decrypt(b"k", otp.encrypt(b"k", b"abc")), b"abc")
        with self.assertRaises(ValueError):
            otp.encrypt(b"", b"abc")
