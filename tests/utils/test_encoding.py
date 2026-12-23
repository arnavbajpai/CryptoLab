import unittest

from cryptolab.utils import comparison, encoding


class EncodingTests(unittest.TestCase):
    def test_encoding(self):
        self.assertEqual(encoding.int_to_bytes(256), b"\x01\x00")
        self.assertEqual(encoding.bytes_to_int(b"\x01\x00"), 256)

        self.assertEqual(encoding.int_to_bytes(0), b"\0")
        self.assertEqual(encoding.xor_bytes(b"ab", b"a"), b"\0")
        with self.assertRaises(ValueError):
            encoding.int_to_bytes(-1)

    def test_comparison(self):
        self.assertTrue(comparison.compare_tags(b"a", b"a"))
        self.assertFalse(comparison.compare_tags(b"a", b"b"))
