"""Compare the output sizes of two experimental hash constructions."""

from cryptolab.hashing import merkle_damgard, sponge_hash


def main() -> None:
    message = b"hello"
    print("Merkle-Damgard", merkle_damgard(message, rounds=10).hex())
    print("Sponge", sponge_hash(message, c=8, digest_length=32, rounds=10).hex())


if __name__ == "__main__":
    main()
