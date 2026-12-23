import unittest

from cryptolab import hashing


class HashingTests(unittest.TestCase):
    def test_digest_regression(self):
        self.assertEqual(
            hashing.merkle_damgard(b"abc", rounds=4).hex(),
            "9a5039897071ca4cbc0f59b328cd9052",
        )

    def test_bounds(self):
        self.assertEqual(hashing.sponge_hash(b"", c=8, digest_length=0, rounds=4), b"")
        with self.assertRaises(ValueError):
            hashing.sponge_hash(b"", c=16, digest_length=1, rounds=4)
        with self.assertRaises(ValueError):
            hashing.davies_meyer(bytes(33), rounds=4)
