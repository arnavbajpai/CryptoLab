
import secrets
from dataclasses import dataclass

from educrypto import dh
from educrypto.dh import DHParameters, DHPrivateKey, DHPublicKey
from educrypto.hashing import sponge_hash


@dataclass(frozen=True, slots=True)
class SchnorrSignature:
    R: int
    s: int


def generate_keypair(parameters: DHParameters) -> tuple[DHPublicKey, DHPrivateKey]:
    """Reuse the Week 8 key generator, with the public key first."""
    return dh.generate_keypair(parameters)


def hash(parameters: DHParameters, R: int, message: bytes) -> int:
    """Hash the fixed-width commitment followed by the raw message."""
    length = (parameters.p.bit_length() + 7) // 8
    digest = sponge_hash(
        R.to_bytes(length, "big") + message,
        c=8, digest_length=32, rounds=20,
    )
    return int.from_bytes(digest, "big") % parameters.q


def sign(private_key: DHPrivateKey, message: bytes) -> SchnorrSignature:
    parameters = private_key.parameters
    k = secrets.randbelow(parameters.q - 1) + 1
    R = pow(parameters.g, k, parameters.p)
    r = hash(parameters, R, message)
    s = (k + r * private_key.exponent) % parameters.q
    return SchnorrSignature(R, s)


def verify(public_key: DHPublicKey, message: bytes, signature: SchnorrSignature) -> bool:
    parameters = public_key.parameters
    if not 1 <= signature.R < parameters.p:
        return False
    if pow(signature.R, parameters.q, parameters.p) != 1:
        return False
    if not 0 <= signature.s < parameters.q:
        return False
    r = hash(parameters, signature.R, message)
    return pow(parameters.g, signature.s, parameters.p) == (
        signature.R * pow(public_key.value, r, parameters.p)
    ) % parameters.p
