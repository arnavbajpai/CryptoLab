import inspect
import unittest

import cryptolab
from cryptolab import (
    FFDHE2048,
    decrypt_etm,
    encrypt_etm,
    generate_schnorr_keypair,
    sign,
    verify,
)


class PublicAPITests(unittest.TestCase):
    def test_exports(self):
        for name in cryptolab.__all__:
            with self.subTest(name=name):
                value = getattr(cryptolab, name)
                if inspect.isfunction(value):
                    self.assertTrue(inspect.getdoc(value))

    def test_domain_exports(self):
        names = set()
        for package in (
            cryptolab.symmetric,
            cryptolab.asymmetric,
            cryptolab.hashing,
            cryptolab.authentication,
            cryptolab.post_quantum,
            cryptolab.pki,
            cryptolab.utils,
        ):
            for name in package.__all__:
                self.assertIs(getattr(package, name), getattr(cryptolab, name))
                names.add(name)
        self.assertEqual(names, set(cryptolab.__all__))

    def test_aliases(self):
        for module in (
            cryptolab.post_quantum.lwe,
            cryptolab.asymmetric.dh,
            cryptolab.asymmetric.schnorr,
        ):
            name = module.__name__.split(".")[-1]
            self.assertIs(
                getattr(cryptolab, f"generate_{name}_keypair"), module.generate_keypair
            )
        for module in (cryptolab.symmetric.otp, cryptolab.post_quantum.lwe):
            name = module.__name__.split(".")[-1]
            for op in ("encrypt", "decrypt"):
                self.assertIs(getattr(cryptolab, f"{op}_{name}"), getattr(module, op))

    def test_authenticated_message(self):
        key = bytes(range(48))
        iv, header, ciphertext, tag = encrypt_etm(
            key, b"hello", iv=bytes(8), associated_data=b"demo", rounds=10
        )
        self.assertEqual(
            decrypt_etm(key, ciphertext, tag, iv=iv, associated_data=header, rounds=10),
            b"hello",
        )

    def test_signatures(self):
        public, private = generate_schnorr_keypair(FFDHE2048)
        self.assertTrue(verify(public, b"hello", sign(private, b"hello")))
