import math

from cryptolab.utils.encoding import xor_bytes


def _repeat_pad(pad: bytes, length: int) -> bytes:
    repeats = math.ceil(length / len(pad))
    return pad * repeats


def encrypt(key: bytes, message: bytes) -> bytes:
    """XOR the message with a nonempty repeating key."""
    return xor_bytes(_repeat_pad(key, len(message)), message)


def decrypt(key: bytes, ciphertext: bytes) -> bytes:
    """Undo repeating-key XOR with the original nonempty key."""
    return xor_bytes(_repeat_pad(key, len(ciphertext)), ciphertext)
