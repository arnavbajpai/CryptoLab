"""Symmetric ciphers, modes and authenticated encryption."""

from typing import TYPE_CHECKING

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
from .spn import BLOCK_SIZE, decrypt_block, encrypt_block

__all__ = [
    "BLOCK_SIZE",
    "decrypt_block",
    "decrypt_cbc",
    "decrypt_ctr",
    "decrypt_ecb",
    "decrypt_etm",
    "decrypt_mte",
    "decrypt_otp",
    "encrypt_block",
    "encrypt_cbc",
    "encrypt_ctr",
    "encrypt_ecb",
    "encrypt_etm",
    "encrypt_mte",
    "encrypt_otp",
    "pkcs7_pad",
    "pkcs7_unpad",
]

# Hashes and MACs depend on the block primitives above. Load their consumers
# only after those primitives are available, regardless of import order.
if TYPE_CHECKING:
    from .aead import decrypt_etm, decrypt_mte, encrypt_etm, encrypt_mte
else:

    def __getattr__(name: str):
        if name in {"decrypt_etm", "decrypt_mte", "encrypt_etm", "encrypt_mte"}:
            from . import aead

            globals()[name] = getattr(aead, name)
            return globals()[name]
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
