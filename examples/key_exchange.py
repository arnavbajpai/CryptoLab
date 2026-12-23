"""Compare two experimental DH results without printing secret material."""

from cryptolab.asymmetric import derive_shared_key, generate_dh_keypair
from cryptolab.pki import FFDHE2048


def main() -> None:
    alice_public, alice_private = generate_dh_keypair(FFDHE2048)
    bob_public, bob_private = generate_dh_keypair(FFDHE2048)
    alice_result = derive_shared_key(alice_private, bob_public)
    bob_result = derive_shared_key(bob_private, alice_public)
    if alice_result != bob_result:
        raise ValueError("Shared keys differ")
    print("Shared keys match")


if __name__ == "__main__":
    main()
