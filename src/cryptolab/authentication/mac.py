from hmac import compare_digest

from cryptolab.symmetric.modes import _xor_bytes, encrypt_cbc, pkcs7_pad
from cryptolab.symmetric.spn import encrypt_block

BLOCK_SIZE = 16
ZERO_BLOCK = bytes(BLOCK_SIZE)


def cmac(key: bytes, message: bytes, *, sbox: bytes, rounds: int) -> bytes:
    """Return a 16-byte tag using the custom two-key construction and a 32-byte key.

    Args:
        key: 32-byte key.
        message: Raw message bytes.
        sbox: Permutation of all 256 byte values.
        rounds: Positive number of block cipher rounds.

    Returns:
        16-byte authentication tag.

    Raises:
        ValueError: Invalid cipher settings or input dimensions.
    """
    if len(key) != 32:
        raise ValueError("Expected a 32-byte MAC key")
    k_enc = key[:BLOCK_SIZE]
    k_last = key[BLOCK_SIZE:]

    padded = pkcs7_pad(message)
    blocks = [padded[i : i + BLOCK_SIZE] for i in range(0, len(padded), BLOCK_SIZE)]

    chaining_value = ZERO_BLOCK

    for block in blocks[:-1]:
        chaining_value = encrypt_block(
            k_enc,
            _xor_bytes(block, chaining_value),
            sbox=sbox,
            rounds=rounds,
        )

    final_input = _xor_bytes(blocks[-1], chaining_value)
    final_input = _xor_bytes(final_input, k_last)

    return encrypt_block(
        k_enc,
        final_input,
        sbox=sbox,
        rounds=rounds,
    )


def verify_cmac(
    key: bytes, message: bytes, tag: bytes, *, sbox: bytes, rounds: int
) -> bool:
    """Check the supplied tag against the custom two-key MAC.

    Args:
        key: 32-byte key.
        message: Raw message bytes.
        tag: 16-byte authentication tag.
        sbox: Permutation of all 256 byte values.
        rounds: Positive number of block cipher rounds.

    Returns:
        True if verification succeeds, otherwise False.

    Raises:
        ValueError: Invalid cipher settings or input dimensions.
    """
    if len(tag) != BLOCK_SIZE:
        return False

    expected = cmac(key, message, sbox=sbox, rounds=rounds)
    return compare_digest(expected, tag)


def pfmac(key: bytes, message: bytes, *, sbox: bytes, rounds: int) -> bytes:
    """Return a 16-byte length-prefixed CBC tag using a 16-byte key.

    Args:
        key: 16-byte key.
        message: Raw message bytes.
        sbox: Permutation of all 256 byte values.
        rounds: Positive number of block cipher rounds.

    Returns:
        16-byte authentication tag.

    Raises:
        ValueError: Invalid cipher settings or input dimensions.
    """
    padded = pkcs7_pad(message)
    block_count = len(padded) // BLOCK_SIZE
    encoded_count = block_count.to_bytes(BLOCK_SIZE, byteorder="big")

    ciphertext = encrypt_cbc(
        key,
        encoded_count + message,
        iv=ZERO_BLOCK,
        sbox=sbox,
        rounds=rounds,
    )

    return ciphertext[-BLOCK_SIZE:]


def verify_pfmac(
    key: bytes, message: bytes, tag: bytes, *, sbox: bytes, rounds: int
) -> bool:
    """Check the supplied tag against the length-prefixed CBC MAC.

    Args:
        key: 16-byte key.
        message: Raw message bytes.
        tag: 16-byte authentication tag.
        sbox: Permutation of all 256 byte values.
        rounds: Positive number of block cipher rounds.

    Returns:
        True if verification succeeds, otherwise False.

    Raises:
        ValueError: Invalid cipher settings or input dimensions.
    """
    if len(tag) != BLOCK_SIZE:
        return False

    expected = pfmac(key, message, sbox=sbox, rounds=rounds)
    return compare_digest(expected, tag)
