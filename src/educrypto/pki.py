from educrypto.dh import DHPrivateKey, DHPublicKey
from educrypto.schnorr import sign, verify
from educrypto.pki_helpers import Certificate, encode_certificate_fields


def issue_certificate(
    root_private_key: DHPrivateKey,
    hostname: str,
    server_public_key: DHPublicKey,
    expires_at: int,
) -> Certificate:

    message = encode_certificate_fields(
        hostname, server_public_key, expires_at
    )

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