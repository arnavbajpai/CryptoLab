"""Round-trip a sample message with experimental authenticated encryption."""

from secrets import token_bytes

from cryptolab.symmetric import decrypt_etm, encrypt_etm


def main() -> None:
    key = token_bytes(48)
    iv, header, ciphertext, tag = encrypt_etm(
        key, b"hello", iv=token_bytes(8), associated_data=b"demo", rounds=10
    )
    message = decrypt_etm(
        key, ciphertext, tag, iv=iv, associated_data=header, rounds=10
    )
    if message is None:
        raise ValueError("Message authentication failed")
    print(message.decode())


if __name__ == "__main__":
    main()
