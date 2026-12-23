# CryptoLab

A pure Python library for experimenting with cryptographic constructions.
Requires Python 3.14 or later and has no runtime dependencies.

**Experimental software. Do not use it to protect real data.** The library
uses a custom block cipher, hashes and authentication schemes. It has no
independent security audit or constant-time guarantee. The AES substitution
table does not make the cipher AES. The LWE example is not ML-KEM.

## Install from source

From the repository root, in a virtual environment, run

```sh
python -m pip install .
```

## Public API

Import functions directly from `cryptolab`. Existing imports such as
`from cryptolab.modes import encrypt_ctr` also work. Use `help(cryptolab)`
after `import cryptolab` to browse the public names and signatures.

### Authenticate and recover a message

This example uses a fresh random key and IV. The round count is illustrative.

```python
from secrets import token_bytes
from cryptolab import encrypt_etm, decrypt_etm

key = token_bytes(48)
iv, header, ciphertext, tag = encrypt_etm(
    key, b"hello", iv=token_bytes(8), associated_data=b"demo", rounds=10
)
message = decrypt_etm(
    key, ciphertext, tag, iv=iv, associated_data=header, rounds=10
)
assert message == b"hello"
```

### Sign and verify

```python
from cryptolab import FFDHE2048, generate_schnorr_keypair, sign, verify

public_key, private_key = generate_schnorr_keypair(FFDHE2048)
signature = sign(private_key, b"hello")
assert verify(public_key, b"hello", signature)
```

Key generators return the public key first. Use `generate_dh_keypair` for
Diffie–Hellman and `generate_lwe_keypair` with `encrypt_lwe` and `decrypt_lwe`
for the LWE example.

### Inspect padding

Inspect how PKCS#7 padding fills a 16-byte block.

```python
from cryptolab import pkcs7_pad, pkcs7_unpad

padded = pkcs7_pad(b"hello")
assert padded == b"hello" + bytes([11]) * 11
assert pkcs7_unpad(padded) == b"hello"
```

## Modules

| Modules | Purpose |
| --- | --- |
| `spn`, `modes` | 16-byte substitution–permutation cipher with ECB, CBC and CTR |
| `otp` | XOR with a repeating key when the key is shorter than the message |
| `hashing`, `mac`, `aead` | Hashes, message authentication and authenticated encryption |
| `dh`, `primality`, `schnorr`, `pki` | Key exchange, probable-prime testing, signatures and simplified certificates |
| `lwe` | Bitwise learning-with-errors encryption |
| `encoding`, `timing` | Byte conversions and tag comparison |

CBC takes a 16-byte IV and CTR takes an 8-byte IV. Both authenticated
encryption variants use CTR, a 48-byte key and up to 15 bytes of associated
data. Authentication failure returns `None`. Invalid input sizes or padding
can raise `ValueError`.

## Development

```sh
python -m pip install -e . build twine
python -m unittest discover -s tests
python -m build
python -m twine check --strict dist/*
```

## License

[MIT](LICENSE)
