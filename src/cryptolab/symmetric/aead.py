from cryptolab.authentication.mac import cmac, verify_cmac
from cryptolab.hashing.constructions import AES_SBOX, merkle_damgard
from cryptolab.symmetric.modes import decrypt_ctr, encrypt_ctr


def _split_key(key: bytes) -> tuple[bytes, bytes]:
    if len(key) != 48:
        raise ValueError("Expected a 48-byte key")
    return key[:16], key[16:]


def _pad_associated_data(associated_data: bytes) -> bytes:
    if len(associated_data) > 15:
        raise ValueError("Associated data must fit in 15 bytes")
    return associated_data + b"\x80" + b"\x00" * (15 - len(associated_data))


def encrypt_mte(
    key: bytes,
    plaintext: bytes,
    *,
    iv: bytes,
    associated_data: bytes,
    sbox: bytes = AES_SBOX,
    rounds: int,
) -> tuple[bytes, bytes, bytes]:
    """Return (iv, associated_data, ciphertext) with the tag inside the ciphertext.

    Args:
        key: 48-byte key.
        plaintext: Bytes to encrypt.
        iv: 8-byte initialization vector.
        associated_data: Public header of at most 15 bytes.
        sbox: Permutation of all 256 byte values.
        rounds: Positive number of block cipher rounds.

    Returns:
        IV, header and ciphertext containing the tag.

    Raises:
        ValueError: Invalid cipher settings or input dimensions.
    """
    k_enc, k_mac = _split_key(key)

    padded_ad = _pad_associated_data(associated_data)

    tag = cmac(
        k_mac,
        iv + padded_ad + plaintext,
        sbox=sbox,
        rounds=rounds,
    )

    combined = tag + plaintext

    ciphertext = encrypt_ctr(
        k_enc,
        combined,
        iv=iv,
        sbox=sbox,
        rounds=rounds,
    )

    return iv, associated_data, ciphertext


def decrypt_mte(
    key: bytes,
    ciphertext: bytes,
    *,
    iv: bytes,
    associated_data: bytes,
    sbox: bytes = AES_SBOX,
    rounds: int,
) -> bytes | None:
    """Decrypt and check the embedded tag, returning plaintext or None on failure.

    Args:
        key: 48-byte key.
        ciphertext: Encrypted output from the matching encryption function.
        iv: 8-byte initialization vector.
        associated_data: Public header of at most 15 bytes.
        sbox: Permutation of all 256 byte values.
        rounds: Positive number of block cipher rounds.

    Returns:
        Plaintext bytes or None if authentication fails.

    Raises:
        ValueError: Invalid cipher settings or input dimensions.
    """
    k_enc, k_mac = _split_key(key)

    combined = decrypt_ctr(
        k_enc,
        ciphertext,
        iv=iv,
        sbox=sbox,
        rounds=rounds,
    )

    received_tag = combined[:16]
    plaintext = combined[16:]

    padded_ad = _pad_associated_data(associated_data)

    if not verify_cmac(
        k_mac,
        iv + padded_ad + plaintext,
        received_tag,
        sbox=sbox,
        rounds=rounds,
    ):
        return None

    return plaintext


def encrypt_etm(
    key: bytes,
    plaintext: bytes,
    *,
    iv: bytes,
    associated_data: bytes,
    sbox: bytes = AES_SBOX,
    rounds: int,
) -> tuple[bytes, bytes, bytes, bytes]:
    """Return (iv, associated_data, ciphertext, tag) using a 48-byte key and 8-byte IV.

    Args:
        key: 48-byte key.
        plaintext: Bytes to encrypt.
        iv: 8-byte initialization vector.
        associated_data: Public header of at most 15 bytes.
        sbox: Permutation of all 256 byte values.
        rounds: Positive number of block cipher rounds.

    Returns:
        IV, header, ciphertext and tag, in order.

    Raises:
        ValueError: Invalid cipher settings or input dimensions.
    """
    k_enc, k_mac = _split_key(key)

    ciphertext = encrypt_ctr(
        k_enc,
        plaintext,
        iv=iv,
        sbox=sbox,
        rounds=rounds,
    )

    padded_ad = _pad_associated_data(associated_data)

    digest = merkle_damgard(
        padded_ad + iv + ciphertext,
        sbox=sbox,
        rounds=rounds,
    )

    tag = cmac(
        k_mac,
        digest,
        sbox=sbox,
        rounds=rounds,
    )

    return iv, associated_data, ciphertext, tag


def decrypt_etm(
    key: bytes,
    ciphertext: bytes,
    tag: bytes,
    *,
    iv: bytes,
    associated_data: bytes,
    sbox: bytes = AES_SBOX,
    rounds: int,
) -> bytes | None:
    """Verify the separate tag and return plaintext or None on authentication failure.

    Args:
        key: 48-byte key.
        ciphertext: Encrypted output from the matching encryption function.
        tag: 16-byte authentication tag.
        iv: 8-byte initialization vector.
        associated_data: Public header of at most 15 bytes.
        sbox: Permutation of all 256 byte values.
        rounds: Positive number of block cipher rounds.

    Returns:
        Plaintext bytes or None if authentication fails.

    Raises:
        ValueError: Invalid cipher settings or input dimensions.
    """
    k_enc, k_mac = _split_key(key)

    padded_ad = _pad_associated_data(associated_data)

    digest = merkle_damgard(
        padded_ad + iv + ciphertext,
        sbox=sbox,
        rounds=rounds,
    )

    if not verify_cmac(
        k_mac,
        digest,
        tag,
        sbox=sbox,
        rounds=rounds,
    ):
        return None

    return decrypt_ctr(
        k_enc,
        ciphertext,
        iv=iv,
        sbox=sbox,
        rounds=rounds,
    )
