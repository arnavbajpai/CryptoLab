from __future__ import annotations

import json
from urllib.request import Request, urlopen

from educrypto.hashing import AES_SBOX, SPONGE_KEY, sponge_hash
from educrypto.spn import encrypt_block

ROUNDS = 10

def _post(base_url: str, path: str, data: dict | None = None) -> dict:
    url = f"{base_url.rstrip('/')}/{path.lstrip('/')}"
    body = None
    headers = {}

    if data is not None:
        body = json.dumps(data).encode()
        headers["Content-Type"] = "application/json"

    request = Request(url, data=body, headers=headers, method="POST")

    with urlopen(request, timeout=30) as response:
        return json.loads(response.read().decode())


def _hash1_collision() -> tuple[bytes, bytes]:
    seen = {}

    for i in range(1 << 16):
        message = i.to_bytes(2, "big")
        digest = sponge_hash(message, c=13, digest_length=3, sbox=AES_SBOX, rounds=ROUNDS)

        if digest in seen:
            return seen[digest], message

        seen[digest] = message

    raise RuntimeError("failed to find hash1 collision")


def _hash2_collision() -> tuple[bytes, bytes]:
    rate = 13
    seen = {}

    for i in range(1 << 20):
        p1 = i.to_bytes(rate, "big")
        state = encrypt_block(SPONGE_KEY, p1 + b"\x00" * 3, sbox=AES_SBOX, rounds=ROUNDS)
        capacity = state[rate:]

        if capacity in seen:
            old_p1, old_state = seen[capacity]
            r1 = old_state[:rate]
            r2 = state[:rate]
            p2 = bytes(rate)
            p2_prime = bytes(a ^ b for a, b in zip(r1, r2))

            left = old_p1 + p2
            right = p1 + p2_prime
            return left, right

        seen[capacity] = (p1, state)

    raise RuntimeError("failed to find hash2 collision")


def solve(base_url: str) -> str:
    game = _post(base_url, "/api/v1/games")
    game_id = game["game_id"]

    left1, right1 = _hash1_collision()
    result1 = _post(base_url, f"/api/v1/games/{game_id}/collide", {
        "hash_id": "hash1",
        "left_hex": left1.hex(),
        "right_hex": right1.hex(),
    })

    if not result1["valid"]:
        raise RuntimeError("hash1 collision failed")

    left2, right2 = _hash2_collision()
    result2 = _post(base_url, f"/api/v1/games/{game_id}/collide", {
        "hash_id": "hash2",
        "left_hex": left2.hex(),
        "right_hex": right2.hex(),
    })

    if not result2["valid"]:
        raise RuntimeError("hash2 collision failed")

    return result2["secret"]