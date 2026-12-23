import unittest

from cryptolab import hashing
from cryptolab.symmetric import modes

OPTIONS = {"sbox": hashing.AES_SBOX, "rounds": 4}
KEY = bytes(range(48))


class ModesTests(unittest.TestCase):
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
