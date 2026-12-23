# CryptoLab

CryptoLab is a pure Python library for exploring how cryptographic
primitives fit together. You can inspect individual operations such as block
padding, then follow how the library combines them into encryption,
authentication, key exchange and digital signatures.

**Python 3.11+** · **No runtime dependencies** · **MIT license**

**Experimental software. Do not use it to protect real data.** The library
uses a custom block cipher, hashes and authentication schemes. It has no
independent security audit or constant-time guarantee. The AES substitution
table does not make the cipher AES. The LWE example is not ML-KEM.

**Development status** · No official release yet. See the
[unreleased changes](CHANGELOG.md) and [security policy](SECURITY.md).

## Getting started

Use Python 3.11 through 3.14. Clone the repository and create an isolated environment. If you already
have a checkout, start in the folder containing `pyproject.toml`.

```sh
git clone https://github.com/arnavbajpai/CryptoLab.git
cd CryptoLab
python3 -m venv .venv
source .venv/bin/activate
```

On Windows PowerShell, replace the last two commands with

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Install the package and check which version Python imports.

```sh
python -m pip install .
python -c "import cryptolab; print(cryptolab.__version__)"
```

### First call

Inspect how PKCS#7 padding fills a 16-byte block.

```python
from cryptolab import pkcs7_pad, pkcs7_unpad

padded = pkcs7_pad(b"hello")
assert padded == b"hello" + bytes([11]) * 11
assert pkcs7_unpad(padded) == b"hello"
```

## Finding a function

Use the package root for direct imports or a subpackage to explore related
operations. Both paths expose the same functions.

```python
from cryptolab import encrypt_ctr
from cryptolab.symmetric import encrypt_ctr as symmetric_ctr

assert encrypt_ctr is symmetric_ctr
```

| Subpackage | What it covers | Example imports |
| --- | --- | --- |
| `cryptolab.symmetric` | Block cipher, ECB, CBC, CTR, repeating-key XOR and authenticated encryption | `encrypt_cbc`, `decrypt_etm` |
| `cryptolab.asymmetric` | Diffie–Hellman key exchange and Schnorr signatures | `generate_dh_keypair`, `sign`, `verify` |
| `cryptolab.hashing` | Davies–Meyer compression, Merkle–Damgård and sponge hashing | `merkle_damgard`, `sponge_hash` |
| `cryptolab.authentication` | Message authentication codes | `cmac`, `verify_pfmac` |
| `cryptolab.post_quantum` | Bitwise learning-with-errors encryption | `LWEParameters`, `encrypt_lwe` |
| `cryptolab.pki` | Simplified certificates and a fixed DH group | `issue_certificate`, `FFDHE2048` |
| `cryptolab.utils` | Byte conversions, primality tests and tag comparison | `int_to_bytes`, `compare_tags` |

Use `help(encrypt_ctr)` to see its signature and documentation. If you used
an earlier checkout, update flat module imports such as `cryptolab.modes`
to `cryptolab.symmetric`. Modules beginning with an underscore are internal.

## Examples

### Authenticate and recover a message

This example uses a fresh random key and IV. The round count is illustrative.

```python
from secrets import token_bytes
from cryptolab.symmetric import encrypt_etm, decrypt_etm

key = token_bytes(48)
iv, header, ciphertext, tag = encrypt_etm(
    key, b"hello", iv=token_bytes(8), associated_data=b"demo", rounds=10
)
message = decrypt_etm(
    key, ciphertext, tag, iv=iv, associated_data=header, rounds=10
)
assert message == b"hello"
```

CBC takes a 16-byte IV and CTR takes an 8-byte IV. Both authenticated
encryption variants use CTR, a 48-byte key and up to 15 bytes of associated
data. Authentication failure returns `None`. Invalid input sizes or padding
can raise `ValueError`.

### Sign and verify

```python
from cryptolab.asymmetric import generate_schnorr_keypair, sign, verify
from cryptolab.pki import FFDHE2048

public_key, private_key = generate_schnorr_keypair(FFDHE2048)
signature = sign(private_key, b"hello")
assert verify(public_key, b"hello", signature)
```

Key generators return the public key first. Use `generate_dh_keypair` for
Diffie–Hellman and `generate_lwe_keypair` with `encrypt_lwe` and `decrypt_lwe`
for the LWE example.

## Run the examples

From the repository root, run any of these scripts after installation.
Each uses disposable inputs and requires no configuration.

```sh
python examples/symmetric_encryption.py
python examples/hashing.py
python examples/key_exchange.py
python examples/digital_signatures.py
```

## Development

Source code lives in `src/cryptolab/`. Tests mirror the seven subpackages
and check public imports, installed package data and examples.

```sh
python -m pip install -e ".[dev]"
python -I -m unittest discover -s tests
```

See [Contributing](CONTRIBUTING.md) for formatting, type checking,
packaging and pull request instructions.

## License

[MIT](LICENSE)
