from educrypto.hashing import AES_SBOX, merkle_damgard
from educrypto.mac import cmac, verify_cmac
from educrypto.modes import encrypt_ctr, decrypt_ctr


def _pad_associated_data(associated_data: bytes) -> bytes:
    return (
        associated_data
        + b"\x80"
        + b"\x00" * (15 - len(associated_data))
    )


def encrypt_mte(
    key: bytes,
    plaintext: bytes,
    *,
    iv: bytes,
    associated_data: bytes,
    sbox: bytes = AES_SBOX,
    rounds: int,
) -> tuple[bytes, bytes, bytes]:
    k_enc = key[:16]
    k_mac = key[16:48]

    padded_ad = _pad_associated_data(associated_data)

    tag = cmac(
        k_mac,
        iv + padded_ad + plaintext,
        sbox=sbox,
        rounds=rounds,
    )

    combined = tag + plaintext

    ciphertext = encrypt_ctr(
        k_enc,
        combined,
        iv=iv,
        sbox=sbox,
        rounds=rounds,
    )

    return iv, associated_data, ciphertext


def decrypt_mte(
    key: bytes,
    ciphertext: bytes,
    *,
    iv: bytes,
    associated_data: bytes,
    sbox: bytes = AES_SBOX,
    rounds: int,
) -> bytes | None:
    k_enc = key[:16]
    k_mac = key[16:48]

    combined = decrypt_ctr(
        k_enc,
        ciphertext,
        iv=iv,
        sbox=sbox,
        rounds=rounds,
    )

    received_tag = combined[:16]
    plaintext = combined[16:]

    padded_ad = _pad_associated_data(associated_data)

    if not verify_cmac(
        k_mac,
        iv + padded_ad + plaintext,
        received_tag,
        sbox=sbox,
        rounds=rounds,
    ):
        return None

    return plaintext


def encrypt_etm(
    key: bytes,
    plaintext: bytes,
    *,
    iv: bytes,
    associated_data: bytes,
    sbox: bytes = AES_SBOX,
    rounds: int,
) -> tuple[bytes, bytes, bytes, bytes]:
    k_enc = key[:16]
    k_mac = key[16:48]

    ciphertext = encrypt_ctr(
        k_enc,
        plaintext,
        iv=iv,
        sbox=sbox,
        rounds=rounds,
    )

    padded_ad = _pad_associated_data(associated_data)

    digest = merkle_damgard(
        padded_ad + iv + ciphertext,
        sbox=sbox,
        rounds=rounds,
    )

    tag = cmac(
        k_mac,
        digest,
        sbox=sbox,
        rounds=rounds,
    )

    return iv, associated_data, ciphertext, tag


def decrypt_etm(
    key: bytes,
    ciphertext: bytes,
    tag: bytes,
    *,
    iv: bytes,
    associated_data: bytes,
    sbox: bytes = AES_SBOX,
    rounds: int,
) -> bytes | None:
    k_enc = key[:16]
    k_mac = key[16:48]

    padded_ad = _pad_associated_data(associated_data)

    digest = merkle_damgard(
        padded_ad + iv + ciphertext,
        sbox=sbox,
        rounds=rounds,
    )

    if not verify_cmac(
        k_mac,
        digest,
        tag,
        sbox=sbox,
        rounds=rounds,
    ):
        return None

    return decrypt_ctr(
        k_enc,
        ciphertext,
        iv=iv,
        sbox=sbox,
        rounds=rounds,
    )