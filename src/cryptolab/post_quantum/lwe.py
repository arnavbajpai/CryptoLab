import secrets
from dataclasses import dataclass

from cryptolab.post_quantum._lwe_utils import (
    bits_to_bytes,
    bytes_to_bits,
    matrix_multiply,
)


@dataclass(frozen=True, slots=True)
class LWEParameters:
    p: int = 12289
    n: int = 704
    m: int = 10240
    error_bound: int = 2


@dataclass(frozen=True, slots=True)
class LWEPublicKey:
    parameters: LWEParameters
    A: list[list[int]]
    t: list[int]


@dataclass(frozen=True, slots=True)
class LWEPrivateKey:
    parameters: LWEParameters
    s: list[int]


@dataclass(frozen=True, slots=True)
class LWEBitCiphertext:
    u: list[int]
    v: int


def generate_keypair(
    parameters: LWEParameters = LWEParameters(),
) -> tuple[LWEPublicKey, LWEPrivateKey]:
    """Sample a public matrix and secret, then publish t = As + e modulo p.

    Args:
        parameters: Group or scheme parameters for both keys.

    Returns:
        Public key followed by private key.
    """
    A = [
        [secrets.randbelow(parameters.p) for _ in range(parameters.n)]
        for _ in range(parameters.m)
    ]
    s = [secrets.randbelow(parameters.p) for _ in range(parameters.n)]
    e = [
        secrets.randbelow(2 * parameters.error_bound + 1) - parameters.error_bound
        for _ in range(parameters.m)
    ]
    product = matrix_multiply(A, [[value] for value in s], modulus=parameters.p)
    t = [
        (row[0] + error) % parameters.p for row, error in zip(product, e, strict=False)
    ]
    return LWEPublicKey(parameters, A, t), LWEPrivateKey(parameters, s)


def encrypt(public_key: LWEPublicKey, plaintext: bytes) -> list[LWEBitCiphertext]:
    """Encrypt each bit with a fresh independent binary selection vector.

    Args:
        public_key: Public key for this operation.
        plaintext: Bytes to encrypt.

    Returns:
        One ciphertext per plaintext bit, most significant bit first.
    """
    parameters = public_key.parameters
    ciphertext = []
    for bit in bytes_to_bits(plaintext):
        r = [secrets.randbelow(2) for _ in range(parameters.m)]
        u = matrix_multiply([r], public_key.A, modulus=parameters.p)[0]
        v = (
            sum(choice * value for choice, value in zip(r, public_key.t, strict=False))
            + (parameters.p // 2) * bit
        ) % parameters.p
        ciphertext.append(LWEBitCiphertext(u, v))
    return ciphertext


def decrypt(private_key: LWEPrivateKey, ciphertext: list[LWEBitCiphertext]) -> bytes:
    """Decode each bit by circular distance, resolving ties to zero.

    Args:
        private_key: Recipient's private key.
        ciphertext: Encrypted output from the matching encryption function.

    Returns:
        Plaintext bytes.
    """
    parameters = private_key.parameters
    p = parameters.p
    h = p // 2
    bits = []
    for bit in ciphertext:
        x = (bit.v - sum(u * s for u, s in zip(bit.u, private_key.s, strict=False))) % p
        d0 = min(x, p - x)
        d1 = min((x - h) % p, (h - x) % p)
        bits.append(0 if d0 <= d1 else 1)
    return bits_to_bytes(bits)
