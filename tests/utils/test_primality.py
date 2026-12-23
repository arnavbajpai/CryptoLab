import unittest

from cryptolab.utils import primality


class PrimalityTests(unittest.TestCase):
    def test_primes(self):
        self.assertTrue(primality.is_probable_prime(101))
        for n in (-1, 0, 1, 121):
            self.assertFalse(primality.is_probable_prime(n))
