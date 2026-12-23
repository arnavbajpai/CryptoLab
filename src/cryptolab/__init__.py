"""Experimental cryptography for study. Never use it to protect real data."""

from .aead import decrypt_etm, decrypt_mte, encrypt_etm, encrypt_mte
from .dh import (
    DHParameters,
    DHPrivateKey,
    DHPublicKey,
    derive_shared_key,
    derive_shared_key_bytes,
)
from .dh import generate_keypair as generate_dh_keypair
from .dh import generate_parameters as generate_dh_parameters
from .encoding import bytes_to_int, int_to_bytes, xor_bytes
from .hashing import AES_SBOX, davies_meyer, merkle_damgard, sponge_hash
from .lwe import LWEBitCiphertext, LWEParameters, LWEPrivateKey, LWEPublicKey
from .lwe import decrypt as decrypt_lwe
from .lwe import encrypt as encrypt_lwe
from .lwe import generate_keypair as generate_lwe_keypair
from .mac import cmac, pfmac, verify_cmac, verify_pfmac
from .modes import (
    decrypt_cbc,
    decrypt_ctr,
    decrypt_ecb,
    encrypt_cbc,
    encrypt_ctr,
    encrypt_ecb,
    pkcs7_pad,
    pkcs7_unpad,
)
from .otp import decrypt as decrypt_otp
from .otp import encrypt as encrypt_otp
from .pki import issue_certificate, verify_certificate
from .pki_helpers import FFDHE2048, Certificate
from .primality import is_probable_prime
from .schnorr import SchnorrSignature, sign, verify
from .schnorr import generate_keypair as generate_schnorr_keypair
from .spn import BLOCK_SIZE, decrypt_block, encrypt_block
from .timing import compare_tags

__version__ = "0.1.0"

__all__ = [
    "AES_SBOX",
    "BLOCK_SIZE",
    "FFDHE2048",
    "Certificate",
    "DHParameters",
    "DHPrivateKey",
    "DHPublicKey",
    "LWEBitCiphertext",
    "LWEParameters",
    "LWEPrivateKey",
    "LWEPublicKey",
    "SchnorrSignature",
    "bytes_to_int",
    "cmac",
    "compare_tags",
    "davies_meyer",
    "decrypt_block",
    "decrypt_cbc",
    "decrypt_ctr",
    "decrypt_ecb",
    "decrypt_etm",
    "decrypt_lwe",
    "decrypt_mte",
    "decrypt_otp",
    "derive_shared_key",
    "derive_shared_key_bytes",
    "encrypt_block",
    "encrypt_cbc",
    "encrypt_ctr",
    "encrypt_ecb",
    "encrypt_etm",
    "encrypt_lwe",
    "encrypt_mte",
    "encrypt_otp",
    "generate_dh_keypair",
    "generate_dh_parameters",
    "generate_lwe_keypair",
    "generate_schnorr_keypair",
    "int_to_bytes",
    "is_probable_prime",
    "issue_certificate",
    "merkle_damgard",
    "pfmac",
    "pkcs7_pad",
    "pkcs7_unpad",
    "sign",
    "sponge_hash",
    "verify",
    "verify_certificate",
    "verify_cmac",
    "verify_pfmac",
    "xor_bytes",
]
