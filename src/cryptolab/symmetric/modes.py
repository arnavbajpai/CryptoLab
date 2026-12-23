from cryptolab.symmetric.spn import decrypt_block, encrypt_block

BLOCK_SIZE = 16


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b, strict=False))


def pkcs7_pad(data: bytes) -> bytes:
    """Append PKCS#7 padding to a multiple of 16 bytes.

    Args:
        data: Bytes to process.

    Returns:
        Padded bytes including at least one padding byte.
    """
    padding_length = BLOCK_SIZE - len(data) % BLOCK_SIZE
    return data + bytes([padding_length]) * padding_length


def pkcs7_unpad(padded_data: bytes) -> bytes:
    """Remove PKCS#7 padding or raise ValueError for malformed input.

    Args:
        padded_data: Nonempty sequence of complete 16-byte blocks.

    Returns:
        Original bytes without padding.

    Raises:
        ValueError: The block length or padding is invalid.

    Examples:
        >>> pkcs7_unpad(pkcs7_pad(b"hello"))
        b'hello'
    """
    if not padded_data or len(padded_data) % BLOCK_SIZE:
        raise ValueError("Invalid PKCS#7 padding")
    padding_length = padded_data[-1]
    if not 1 <= padding_length <= BLOCK_SIZE or not padded_data.endswith(
        bytes([padding_length]) * padding_length
    ):
        raise ValueError("Invalid PKCS#7 padding")
    return padded_data[:-padding_length]


def encrypt_ecb(
    key: bytes,
    plaintext: bytes,
    *,
    sbox: bytes,
    rounds: int,
) -> bytes:
    """Encrypt bytes in ECB mode with a 16-byte key. Uses PKCS#7 padding.

    Args:
        key: 16-byte key.
        plaintext: Bytes to encrypt.
        sbox: Permutation of all 256 byte values.
        rounds: Positive number of block cipher rounds.

    Returns:
        Ciphertext bytes.

    Raises:
        ValueError: Invalid cipher settings or input dimensions.
    """
    padded = pkcs7_pad(plaintext)
    ciphertext = bytearray()

    for i in range(0, len(padded), BLOCK_SIZE):
        block = padded[i : i + BLOCK_SIZE]
        ciphertext.extend(encrypt_block(key, block, sbox=sbox, rounds=rounds))

    return bytes(ciphertext)


def decrypt_ecb(
    key: bytes,
    ciphertext: bytes,
    *,
    sbox: bytes,
    rounds: int,
) -> bytes:
    """Decrypt bytes in ECB mode with a 16-byte key. Uses PKCS#7 padding.

    Args:
        key: 16-byte key.
        ciphertext: Encrypted output from the matching encryption function.
        sbox: Permutation of all 256 byte values.
        rounds: Positive number of block cipher rounds.

    Returns:
        Plaintext bytes.

    Raises:
        ValueError: Invalid cipher settings or input dimensions.
    """
    plaintext = bytearray()

    for i in range(0, len(ciphertext), BLOCK_SIZE):
        block = ciphertext[i : i + BLOCK_SIZE]
        plaintext.extend(decrypt_block(key, block, sbox=sbox, rounds=rounds))

    return pkcs7_unpad(bytes(plaintext))


def encrypt_cbc(
    key: bytes,
    plaintext: bytes,
    *,
    iv: bytes,
    sbox: bytes,
    rounds: int,
) -> bytes:
    """Encrypt bytes in CBC mode with a 16-byte key and 16-byte IV. Uses PKCS#7 padding.

    Args:
        key: 16-byte key.
        plaintext: Bytes to encrypt.
        iv: 16-byte initialization vector.
        sbox: Permutation of all 256 byte values.
        rounds: Positive number of block cipher rounds.

    Returns:
        Ciphertext bytes.

    Raises:
        ValueError: Invalid cipher settings or input dimensions.
    """
    padded = pkcs7_pad(plaintext)
    ciphertext = bytearray()
    if len(iv) != BLOCK_SIZE:
        raise ValueError("CBC requires a 16-byte IV")
    previous = iv

    for i in range(0, len(padded), BLOCK_SIZE):
        block = padded[i : i + BLOCK_SIZE]
        block = _xor_bytes(block, previous)
        encrypted = encrypt_block(key, block, sbox=sbox, rounds=rounds)

        ciphertext.extend(encrypted)
        previous = encrypted

    return bytes(ciphertext)


def decrypt_cbc(
    key: bytes,
    ciphertext: bytes,
    *,
    iv: bytes,
    sbox: bytes,
    rounds: int,
) -> bytes:
    """Decrypt bytes in CBC mode with a 16-byte key and 16-byte IV. Uses PKCS#7 padding.

    Args:
        key: 16-byte key.
        ciphertext: Encrypted output from the matching encryption function.
        iv: 16-byte initialization vector.
        sbox: Permutation of all 256 byte values.
        rounds: Positive number of block cipher rounds.

    Returns:
        Plaintext bytes.

    Raises:
        ValueError: Invalid cipher settings or input dimensions.
    """
    plaintext = bytearray()
    if len(iv) != BLOCK_SIZE:
        raise ValueError("CBC requires a 16-byte IV")
    previous = iv

    for i in range(0, len(ciphertext), BLOCK_SIZE):
        block = ciphertext[i : i + BLOCK_SIZE]
        decrypted = decrypt_block(key, block, sbox=sbox, rounds=rounds)

        plaintext.extend(_xor_bytes(decrypted, previous))
        previous = block

    return pkcs7_unpad(bytes(plaintext))


def encrypt_ctr(
    key: bytes,
    plaintext: bytes,
    *,
    iv: bytes,
    sbox: bytes,
    rounds: int,
) -> bytes:
    """Encrypt bytes in CTR mode with a 16-byte key and 8-byte IV. No padding is applied.

    Args:
        key: 16-byte key.
        plaintext: Bytes to encrypt.
        iv: 8-byte initialization vector.
        sbox: Permutation of all 256 byte values.
        rounds: Positive number of block cipher rounds.

    Returns:
        Ciphertext bytes.

    Raises:
        ValueError: Invalid cipher settings or input dimensions.
    """
    if len(iv) != 8:
        raise ValueError("CTR requires an 8-byte IV")
    output = bytearray()

    for counter, i in enumerate(range(0, len(plaintext), BLOCK_SIZE)):
        block = plaintext[i : i + BLOCK_SIZE]
        counter_block = iv + counter.to_bytes(8, "big")
        keystream = encrypt_block(
            key,
            counter_block,
            sbox=sbox,
            rounds=rounds,
        )

        output.extend(_xor_bytes(block, keystream[: len(block)]))

    return bytes(output)


def decrypt_ctr(
    key: bytes,
    ciphertext: bytes,
    *,
    iv: bytes,
    sbox: bytes,
    rounds: int,
) -> bytes:
    """Decrypt bytes in CTR mode with a 16-byte key and 8-byte IV. No padding is applied.

    Args:
        key: 16-byte key.
        ciphertext: Encrypted output from the matching encryption function.
        iv: 8-byte initialization vector.
        sbox: Permutation of all 256 byte values.
        rounds: Positive number of block cipher rounds.

    Returns:
        Plaintext bytes.

    Raises:
        ValueError: Invalid cipher settings or input dimensions.
    """
    return encrypt_ctr(
        key,
        ciphertext,
        iv=iv,
        sbox=sbox,
        rounds=rounds,
    )
