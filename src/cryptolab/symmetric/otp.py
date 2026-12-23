import math

from cryptolab.utils.encoding import xor_bytes


def _repeat_pad(pad: bytes, length: int) -> bytes:
    if not pad:
        raise ValueError("Key must not be empty")
    repeats = math.ceil(length / len(pad))
    return pad * repeats


def encrypt(key: bytes, message: bytes) -> bytes:
    """XOR the message with a nonempty repeating key.

    Args:
        key: Nonempty repeating key.
        message: Raw message bytes.

    Returns:
        Ciphertext bytes.

    Raises:
        ValueError: The key is empty.
    """
    return xor_bytes(_repeat_pad(key, len(message)), message)


def decrypt(key: bytes, ciphertext: bytes) -> bytes:
    """Undo repeating-key XOR with the original nonempty key.

    Args:
        key: Nonempty repeating key.
        ciphertext: Encrypted output from the matching encryption function.

    Returns:
        Plaintext bytes.

    Raises:
        ValueError: The key is empty.
    """
    return xor_bytes(_repeat_pad(key, len(ciphertext)), ciphertext)
