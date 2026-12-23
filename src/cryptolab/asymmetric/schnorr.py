import secrets
from dataclasses import dataclass

from cryptolab.asymmetric.dh import DHParameters, DHPrivateKey, DHPublicKey
from cryptolab.hashing.constructions import sponge_hash

from . import dh


@dataclass(frozen=True, slots=True)
class SchnorrSignature:
    R: int
    s: int


def generate_keypair(parameters: DHParameters) -> tuple[DHPublicKey, DHPrivateKey]:
    """Generate a DH key pair and return the public key first.

    Args:
        parameters: Group or scheme parameters for both keys.

    Returns:
        Public key followed by private key.
    """
    return dh.generate_keypair(parameters)


def hash(parameters: DHParameters, R: int, message: bytes) -> int:
    """Hash the fixed-width commitment followed by the raw message."""
    length = (parameters.p.bit_length() + 7) // 8
    digest = sponge_hash(
        R.to_bytes(length, "big") + message,
        c=8,
        digest_length=32,
        rounds=20,
    )
    return int.from_bytes(digest, "big") % parameters.q


def sign(private_key: DHPrivateKey, message: bytes) -> SchnorrSignature:
    """Return a randomized Schnorr signature over the message bytes.

    Args:
        private_key: Signer's private key.
        message: Raw message bytes.

    Returns:
        A Schnorr signature.
    """
    parameters = private_key.parameters
    k = secrets.randbelow(parameters.q - 1) + 1
    R = pow(parameters.g, k, parameters.p)
    r = hash(parameters, R, message)
    s = (k + r * private_key.exponent) % parameters.q
    return SchnorrSignature(R, s)


def verify(
    public_key: DHPublicKey, message: bytes, signature: SchnorrSignature
) -> bool:
    """Return whether the signature verifies under the supplied public key.

    Args:
        public_key: Public key for this operation.
        message: Raw message bytes.
        signature: Schnorr signature to check.

    Returns:
        True if verification succeeds, otherwise False.
    """
    parameters = public_key.parameters
    if not 1 <= signature.R < parameters.p:
        return False
    if pow(signature.R, parameters.q, parameters.p) != 1:
        return False
    if not 0 <= signature.s < parameters.q:
        return False
    r = hash(parameters, signature.R, message)
    return (
        pow(parameters.g, signature.s, parameters.p)
        == (signature.R * pow(public_key.value, r, parameters.p)) % parameters.p
    )
