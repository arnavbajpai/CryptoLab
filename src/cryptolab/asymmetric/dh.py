import secrets
from dataclasses import dataclass

from cryptolab.hashing.constructions import sponge_hash
from cryptolab.utils.encoding import int_to_bytes
from cryptolab.utils.primality import is_probable_prime


@dataclass(frozen=True, slots=True)
class DHParameters:
    p: int
    g: int
    q: int


@dataclass(frozen=True, slots=True)
class DHPublicKey:
    parameters: DHParameters
    value: int


@dataclass(frozen=True, slots=True)
class DHPrivateKey:
    parameters: DHParameters
    exponent: int


def generate_parameters(*, bits: int = 256) -> DHParameters:
    """Generate safe-prime DH parameters with a modulus of the requested bit length.

    Args:
        bits: Modulus bit length, at least three.

    Returns:
        A DH group with a safe prime modulus.

    Raises:
        ValueError: The modulus length is below three.
    """
    if bits < 3:
        raise ValueError("Modulus must have at least three bits")
    while True:
        # Generate an odd (bits - 1)-bit candidate q.
        q = (1 << (bits - 2)) | secrets.randbits(bits - 2) | 1

        if not is_probable_prime(q):
            continue

        # Construct the safe-prime candidate p = 2q + 1.
        p = 2 * q + 1

        if not is_probable_prime(p):
            continue

        # Find a non-trivial element of the subgroup of order q.
        while True:
            g = secrets.randbelow(p - 1) + 1

            if g == 1 or g == p - 1:
                continue

            if pow(g, q, p) == 1:
                return DHParameters(p=p, g=g, q=q)


def generate_keypair(
    parameters: DHParameters,
) -> tuple[DHPublicKey, DHPrivateKey]:
    # Sample x uniformly from 1 through q - 1.
    """Return the public and private DH keys in that order.

    Args:
        parameters: Group or scheme parameters for both keys.

    Returns:
        Public key followed by private key.
    """
    x = secrets.randbelow(parameters.q - 1) + 1

    # Public value y = g^x mod p.
    y = pow(
        parameters.g,
        x,
        parameters.p,
    )

    public_key = DHPublicKey(
        parameters=parameters,
        value=y,
    )

    private_key = DHPrivateKey(
        parameters=parameters,
        exponent=x,
    )

    return public_key, private_key


def derive_shared_key(
    private_key: DHPrivateKey,
    peer_public_key: DHPublicKey,
) -> int:
    """Compute the shared integer using a trusted peer key from the same group.

    Args:
        private_key: Recipient's private key.
        peer_public_key: Trusted peer key in the same group.

    Returns:
        Shared group element as an integer.
    """
    return pow(
        peer_public_key.value,
        private_key.exponent,
        private_key.parameters.p,
    )


def derive_shared_key_bytes(
    shared_key: int,
    *,
    length: int,
) -> bytes:
    """Hash a shared integer into length bytes with the experimental sponge.

    Args:
        shared_key: Nonnegative shared integer.
        length: Number of output bytes.

    Returns:
        Exactly length bytes.

    Raises:
        ValueError: The shared integer or output length is negative.
    """
    shared_bytes = int_to_bytes(shared_key)

    key_bytes = sponge_hash(
        shared_bytes,
        c=8,
        digest_length=length,
        rounds=20,
    )

    return key_bytes
