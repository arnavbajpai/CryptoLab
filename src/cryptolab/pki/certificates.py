from cryptolab.asymmetric.dh import DHPrivateKey, DHPublicKey
from cryptolab.asymmetric.schnorr import sign, verify
from cryptolab.pki._helpers import Certificate, encode_certificate_fields


def issue_certificate(
    root_private_key: DHPrivateKey,
    hostname: str,
    server_public_key: DHPublicKey,
    expires_at: int,
) -> Certificate:
    """Sign a hostname, server public key and integer expiration time.

    Args:
        root_private_key: Issuer's signing key.
        hostname: Exact host name.
        server_public_key: Server key to certify.
        expires_at: Last valid time, in the same units as now.

    Returns:
        Signed certificate.
    """
    message = encode_certificate_fields(hostname, server_public_key, expires_at)

    signature = sign(root_private_key, message)

    return Certificate(
        hostname=hostname,
        public_key=server_public_key,
        expires_at=expires_at,
        signature=signature,
    )


def verify_certificate(
    certificate: Certificate,
    root_public_key: DHPublicKey,
    *,
    hostname: str,
    now: int,
) -> bool:
    """Check the hostname, expiration time and root signature.

    Args:
        certificate: Certificate to check.
        root_public_key: Trusted issuer key.
        hostname: Exact host name.
        now: Current time in the certificate's time units.

    Returns:
        True if verification succeeds, otherwise False.
    """
    if certificate.hostname != hostname:
        return False

    if now > certificate.expires_at:
        return False

    message = encode_certificate_fields(
        certificate.hostname,
        certificate.public_key,
        certificate.expires_at,
    )

    return verify(root_public_key, message, certificate.signature)
