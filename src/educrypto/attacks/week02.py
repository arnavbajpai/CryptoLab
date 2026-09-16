from __future__ import annotations
import json

from urllib.request import urlopen
from educrypto.spn import decrypt_block, encrypt_block

BLOCK_SIZE = 16
ROUNDS = 10
COMPANY_NAME = "SeedSafe"

SBOX = bytes(
    (((value >> 4) ^ (value & 0x0F)) << 4) | (value & 0x0F)
    for value in range(256)
)

ZERO_KEY = bytes(BLOCK_SIZE)


def _xor_bytes(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))


def _get_json(base_url: str, path: str) -> dict:
    url = f"{base_url.rstrip('/')}/{path.lstrip('/')}"
    with urlopen(url, timeout=5) as response:
        return json.loads(response.read().decode("utf-8"))


def _linear_encrypt(block: bytes) -> bytes:
    return encrypt_block(ZERO_KEY, block, sbox=SBOX, rounds=ROUNDS)


def _linear_decrypt(block: bytes) -> bytes:
    return decrypt_block(ZERO_KEY, block, sbox=SBOX, rounds=ROUNDS)


def solve(base_url: str) -> str:
    data = _get_json(base_url, "/api/v1/backups")
    record = data["backups"][0]

    ciphertext = bytes.fromhex(record["ciphertext_hex"])
    created_at = record["created_at"]
    stamp = f"\n\n{COMPANY_NAME} {created_at}".encode("utf-8")

    for padding_length in range(BLOCK_SIZE):
        known_tail = stamp + (b"\x00" * padding_length)
        tail_start = len(ciphertext) - len(known_tail)
        if tail_start < 0:
            continue

        block_start = ((tail_start + BLOCK_SIZE - 1) // BLOCK_SIZE) * BLOCK_SIZE
        if block_start + BLOCK_SIZE > len(ciphertext):
            continue

        offset = block_start - tail_start
        known_plaintext_block = known_tail[offset : offset + BLOCK_SIZE]
        ciphertext_block = ciphertext[block_start : block_start + BLOCK_SIZE]

        # C = A(P) xor mask, so mask = C xor A(P)
        mask = _xor_bytes(ciphertext_block, _linear_encrypt(known_plaintext_block))

        plaintext_blocks = []
        for start in range(0, len(ciphertext), BLOCK_SIZE):
            block = ciphertext[start : start + BLOCK_SIZE]
            transformed = _xor_bytes(block, mask)
            plaintext_blocks.append(_linear_decrypt(transformed))

        padded_plaintext = b"".join(plaintext_blocks)
        plaintext = padded_plaintext.rstrip(b"\x00")

        if not plaintext.endswith(stamp):
            continue

        secret_bytes = plaintext[: -len(stamp)]
        try:
            return secret_bytes.decode("utf-8")
        except UnicodeDecodeError:
            continue

    raise ValueError("could not recover SeedSafe secret")