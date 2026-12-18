import secrets
import requests
from educrypto import dh, schnorr, aead, pki
from educrypto.pki_helpers import FFDHE2048


def solve(base_url: str) -> str:
    base_url = base_url.rstrip("/")
    session = requests.Session()

    response = session.post(f"{base_url}/api/v1/games", json={})
    response.raise_for_status()
    game = response.json()

    game_id = game["game_id"]
    attempt_id = game["attempt_id"]
    url = f"{base_url}/api/v1/games/{game_id}"

    def post(endpoint, **kwargs):
        response = session.post(
            f"{url}/{endpoint}",
            json={"attempt_id": attempt_id, **kwargs},
        )
        response.raise_for_status()
        result = response.json()
        if result.get("accepted") is False:
            raise RuntimeError(f"Exchange rejected: {endpoint}")
        return result

    root_private = dh.DHPrivateKey(
        FFDHE2048, int(game["compromised_root_signing_private_key"])
    )
    hostname = game["client_hello"]["server_name"]

    server_public, server_private = dh.generate_keypair(FFDHE2048)
    client_hello = {
        "server_name": hostname,
        "key_share": str(server_public.value),
    }
    result = post("server-hello", client_hello=client_hello)
    server_response = result["server_response"]

    real_server_share = dh.DHPublicKey(
        FFDHE2048, int(server_response["key_share"])
    )
    server_shared = dh.derive_shared_key(server_private, real_server_share)
    server_key = dh.derive_shared_key_bytes(server_shared, length=48)

    signing_public, signing_private = dh.generate_keypair(FFDHE2048)
    original_certificate = game["certificate"]
    certificate = pki.issue_certificate(
        root_private, hostname, signing_public, original_certificate["expires_at"]
    )
    certificate_json = {
        "hostname": certificate.hostname,
        "public_key": str(certificate.public_key.value),
        "expires_at": certificate.expires_at,
        "signature": {
            "R": str(certificate.signature.R),
            "s": str(certificate.signature.s),
        },
    }

    attacker_public, attacker_private = dh.generate_keypair(FFDHE2048)
    attacker_share = str(attacker_public.value)
    handshake_signature = schnorr.sign(
        signing_private, attacker_share.encode("utf-8")
    )
    forged_response = {
        "key_share": attacker_share,
        "certificate": certificate_json,
        "signature": {
            "R": str(handshake_signature.R),
            "s": str(handshake_signature.s),
        },
    }

    result = post("client-accept", server_response=forged_response)
    first_record = result["record"]

    client_public = dh.DHPublicKey(
        FFDHE2048, int(game["client_hello"]["key_share"])
    )
    client_shared = dh.derive_shared_key(attacker_private, client_public)
    client_key = dh.derive_shared_key_bytes(client_shared, length=48)

    def decrypt_record(key, record):
        associated_data = record["direction"].encode() + record["sequence"].encode()
        return aead.decrypt_etm(
            key,
            bytes.fromhex(record["ciphertext_hex"]),
            bytes.fromhex(record["tag_hex"]),
            iv=bytes.fromhex(record["iv_hex"]),
            associated_data=associated_data,
            rounds=20,
        )

    def encrypt_record(key, plaintext, direction, sequence):
        iv = secrets.token_bytes(8)
        associated_data = direction.encode() + sequence.encode()
        _, _, ciphertext, tag = aead.encrypt_etm(
            key,
            plaintext,
            iv=iv,
            associated_data=associated_data,
            rounds=20,
        )
        return {
            "direction": direction,
            "sequence": sequence,
            "iv_hex": iv.hex(),
            "ciphertext_hex": ciphertext.hex(),
            "tag_hex": tag.hex(),
        }

    C1 = decrypt_record(client_key, first_record)
    if C1 is None:
        raise RuntimeError("Failed to decrypt C1")

    relay_record = encrypt_record(server_key, C1, direction="0", sequence="0")
    result = post("relay-to-server", record=relay_record)
    server_record = result["record"]

    S1 = decrypt_record(server_key, server_record)
    if S1 is None:
        raise RuntimeError("Failed to decrypt S1")

    relay_record = encrypt_record(client_key, S1, direction="1", sequence="0")
    result = post("relay-to-client", record=relay_record)
    second_record = result["record"]

    C2 = decrypt_record(client_key, second_record)
    if C2 is None:
        raise RuntimeError("Failed to decrypt C2")
    if len(C2) != 32:
        raise RuntimeError("Invalid C2 length")

    result = post("guess", message_hex=C2.hex())
    if not result["correct"]:
        raise RuntimeError("Incorrect challenge guess")

    return result["secret"]