from educrypto.spn import decrypt_block, encrypt_block


BLOCK_SIZE = 16


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def pkcs7_pad(data: bytes) -> bytes:
    padding_length = BLOCK_SIZE - len(data) % BLOCK_SIZE
    return data + bytes([padding_length]) * padding_length


def pkcs7_unpad(padded_data: bytes) -> bytes:
    padding_length = padded_data[-1]
    return padded_data[:-padding_length]


def encrypt_ecb(
    key: bytes,
    plaintext: bytes,
    *,
    sbox: bytes,
    rounds: int,
) -> bytes:
    padded = pkcs7_pad(plaintext)
    ciphertext = bytearray()

    for i in range(0, len(padded), BLOCK_SIZE):
        block = padded[i:i + BLOCK_SIZE]
        ciphertext.extend(
            encrypt_block(key, block, sbox=sbox, rounds=rounds)
        )

    return bytes(ciphertext)


def decrypt_ecb(
    key: bytes,
    ciphertext: bytes,
    *,
    sbox: bytes,
    rounds: int,
) -> bytes:
    plaintext = bytearray()

    for i in range(0, len(ciphertext), BLOCK_SIZE):
        block = ciphertext[i:i + BLOCK_SIZE]
        plaintext.extend(
            decrypt_block(key, block, sbox=sbox, rounds=rounds)
        )

    return pkcs7_unpad(bytes(plaintext))


def encrypt_cbc(
    key: bytes,
    plaintext: bytes,
    *,
    iv: bytes,
    sbox: bytes,
    rounds: int,
) -> bytes:
    padded = pkcs7_pad(plaintext)
    ciphertext = bytearray()
    previous = iv

    for i in range(0, len(padded), BLOCK_SIZE):
        block = padded[i:i + BLOCK_SIZE]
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
    plaintext = bytearray()
    previous = iv

    for i in range(0, len(ciphertext), BLOCK_SIZE):
        block = ciphertext[i:i + BLOCK_SIZE]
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
    output = bytearray()

    for counter, i in enumerate(range(0, len(plaintext), BLOCK_SIZE)):
        block = plaintext[i:i + BLOCK_SIZE]
        counter_block = iv + counter.to_bytes(8, "big")
        keystream = encrypt_block(
            key,
            counter_block,
            sbox=sbox,
            rounds=rounds,
        )

        output.extend(_xor_bytes(block, keystream[:len(block)]))

    return bytes(output)


def decrypt_ctr(
    key: bytes,
    ciphertext: bytes,
    *,
    iv: bytes,
    sbox: bytes,
    rounds: int,
) -> bytes:
    return encrypt_ctr(
        key,
        ciphertext,
        iv=iv,
        sbox=sbox,
        rounds=rounds,
    )