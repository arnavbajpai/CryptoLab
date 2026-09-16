import requests

from educrypto.encoding import xor_bytes

from educrypto.otp import decrypt

COMPANY = "SeedSafe"

def build_suffix(timestamp: str) -> bytes:

    return f"\n\n{COMPANY} {timestamp}".encode("utf-8")

def solve(base_url: str) -> str:

    response = requests.get(f"{base_url}/api/v1/backups").json()

    backup = response["backups"][0]

    encrypted = bytes.fromhex(backup["ciphertext_hex"])

    suffix = build_suffix(backup["created_at"])

    recovered = xor_bytes(encrypted[-len(suffix):], suffix)

    seed = recovered[-16:]

    for offset in range(16):

        candidate = seed[offset:] + seed[:offset]

        plaintext = decrypt(candidate, encrypted)

        if f"\n\n{COMPANY}".encode() in plaintext:

            return plaintext.split(b"\n", 1)[0].decode()

    return ""