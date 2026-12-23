BLOCK_SIZE = 16


def substitute(state: bytes, *, sbox: bytes) -> bytes:
    return bytes(sbox[value] for value in state)


def inverse_substitute(state: bytes, *, sbox: bytes) -> bytes:
    inverse = bytearray(256)
    for index, value in enumerate(sbox):
        inverse[value] = index
    return bytes(inverse[value] for value in state)


def permute(state: bytes) -> bytes:
    result = bytearray(BLOCK_SIZE)
    for i in range(128):
        source_byte = i // 8
        source_bit = 7 - (i % 8)
        bit = (state[source_byte] >> source_bit) & 1

        destination = (13 * i + 17) % 128
        destination_byte = destination // 8
        destination_bit = 7 - (destination % 8)
        result[destination_byte] |= bit << destination_bit

    return bytes(result)


def inverse_permute(state: bytes) -> bytes:
    result = bytearray(BLOCK_SIZE)
    for i in range(128):
        destination = (13 * i + 17) % 128
        source_byte = destination // 8
        source_bit = 7 - (destination % 8)
        bit = (state[source_byte] >> source_bit) & 1

        destination_byte = i // 8
        destination_bit = 7 - (i % 8)
        result[destination_byte] |= bit << destination_bit

    return bytes(result)


def expand_key(key: bytes, *, sbox: bytes, rounds: int) -> tuple[bytes, ...]:
    if len(key) != BLOCK_SIZE or rounds < 1:
        raise ValueError("Expected a 16-byte key and at least one round")
    if len(sbox) != 256 or len(set(sbox)) != 256:
        raise ValueError("The S-box must be a permutation of all 256 bytes")
    round_keys = [key]
    current = key
    mask = (1 << 128) - 1

    for _ in range(rounds):
        value = int.from_bytes(current, "big")
        rotated = ((value >> 1) | ((value & 1) << 127)) & mask
        rotated_bytes = rotated.to_bytes(BLOCK_SIZE, "big")

        current = substitute(rotated_bytes, sbox=sbox)
        round_keys.append(current)

    return tuple(round_keys)


def encrypt_block(key: bytes, plaintext: bytes, *, sbox: bytes, rounds: int) -> bytes:
    """Encrypt one 16-byte block with a 16-byte key and a 256-byte substitution table.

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
    if len(plaintext) != BLOCK_SIZE:
        raise ValueError("Expected a 16-byte block")
    round_keys = expand_key(key, sbox=sbox, rounds=rounds)
    state = bytes(a ^ b for a, b in zip(plaintext, round_keys[0], strict=False))

    for round_number in range(1, rounds + 1):
        state = substitute(state, sbox=sbox)
        state = permute(state)
        state = bytes(
            a ^ b for a, b in zip(state, round_keys[round_number], strict=False)
        )

    return state


def decrypt_block(key: bytes, ciphertext: bytes, *, sbox: bytes, rounds: int) -> bytes:
    """Decrypt one 16-byte block with the original key, substitution table and round
    count.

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
    if len(ciphertext) != BLOCK_SIZE:
        raise ValueError("Expected a 16-byte block")
    round_keys = expand_key(key, sbox=sbox, rounds=rounds)
    state = ciphertext

    for round_number in range(rounds, 0, -1):
        state = bytes(
            a ^ b for a, b in zip(state, round_keys[round_number], strict=False)
        )
        state = inverse_permute(state)
        state = inverse_substitute(state, sbox=sbox)

    return bytes(a ^ b for a, b in zip(state, round_keys[0], strict=False))
