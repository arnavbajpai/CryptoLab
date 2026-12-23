def int_to_bytes(value: int) -> bytes:
    """Encode a nonnegative integer in big-endian order using at least one byte.

    Args:
        value: Nonnegative integer.

    Returns:
        Minimal big-endian representation, including one byte for zero.

    Raises:
        ValueError: The integer is negative.
    """
    if value < 0:
        raise ValueError("Expected a nonnegative integer")
    byte_length = max((value.bit_length() + 7) // 8, 1)
    return value.to_bytes(byte_length)


def bytes_to_int(data: bytes) -> int:
    """Decode unsigned big-endian bytes.

    Args:
        data: Bytes to process.

    Returns:
        Unsigned integer.
    """
    return int.from_bytes(data)


def xor_bytes(left: bytes, right: bytes) -> bytes:
    """XOR corresponding bytes up to the length of the shorter input.

    Args:
        left: First byte string.
        right: Second byte string.

    Returns:
        XOR bytes up to the shorter input length.
    """
    return bytes([x ^ y for x, y in zip(left, right, strict=False)])
