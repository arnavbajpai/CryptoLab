"""Sign and verify the same message with an experimental Schnorr implementation."""

from cryptolab.asymmetric import generate_schnorr_keypair, sign, verify
from cryptolab.pki import FFDHE2048


def main() -> None:
    public, private = generate_schnorr_keypair(FFDHE2048)
    message = b"hello"
    signature = sign(private, message)
    if not verify(public, message, signature):
        raise ValueError("Signature verification failed")
    print("Signature verified")


if __name__ == "__main__":
    main()
