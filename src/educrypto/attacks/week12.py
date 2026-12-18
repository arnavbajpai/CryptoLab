import random
from statistics import median

import requests


TAG_BITS = 128
TAG_BYTES = 16


def solve(base_url: str) -> str:
    base_url = base_url.rstrip("/")
    session = requests.Session()

    response = session.post(f"{base_url}/api/v1/games", json={}, timeout=30)
    response.raise_for_status()
    game_id = response.json()["game_id"]
    url = f"{base_url}/api/v1/games/{game_id}"

    def post(endpoint, payload):
        response = session.post(
            f"{url}/{endpoint}",
            json=payload,
            timeout=60,
        )
        response.raise_for_status()
        return response.json()

    post("oracle", {"message_hex": b"week12-signed-message".hex()})
    message_hex = b"week12-fresh-forgery".hex()

    def make_tag(prefix, position, bit):
        value = ((prefix << 1) | bit) << (TAG_BITS - position - 1)
        return value.to_bytes(TAG_BYTES, "big")

    def verify(tag):
        return post(
            "verify",
            {
                "message_hex": message_hex,
                "tag_hex": tag.hex(),
            },
        )["valid"]

    def forge(tag):
        result = post(
            "forge",
            {
                "message_hex": message_hex,
                "tag_hex": tag.hex(),
            },
        )
        if not result["valid"] or not result["fresh"]:
            raise RuntimeError("Final forgery was rejected")
        return result["secret"]

    def measure(prefix, position, pairs):
        tag0 = make_tag(prefix, position, 0)
        tag1 = make_tag(prefix, position, 1)
        options = [tag0.hex(), tag1.hex()]

        candidates = []
        ordering = []

        for _ in range(pairs):
            order = random.getrandbits(1)
            ordering.append(order)

            if order == 0:
                candidates.extend(options)
            else:
                candidates.extend(reversed(options))

        result = post(
            "verifications",
            {
                "message_hex": message_hex,
                "tags_hex": candidates,
            },
        )

        differences = []

        for i, order in enumerate(ordering):
            first = result["results"][2 * i]
            second = result["results"][2 * i + 1]

            if first["valid"]:
                return None, bytes.fromhex(candidates[2 * i])
            if second["valid"]:
                return None, bytes.fromhex(candidates[2 * i + 1])

            time0 = first["elapsed_ns"]
            time1 = second["elapsed_ns"]

            if order == 1:
                time0, time1 = time1, time0

            differences.append(time1 - time0)

        return int(median(differences) > 0), None

    def recover(pairs):
        prefix = 0

        for position in range(TAG_BITS - 1):
            bit, valid_tag = measure(prefix, position, pairs)

            if valid_tag is not None:
                return valid_tag

            prefix = (prefix << 1) | bit

        for bit in (0, 1):
            tag = make_tag(prefix, TAG_BITS - 1, bit)

            if verify(tag):
                return tag

        return None

    try:
        for pairs in (96, 192, 384):
            tag = recover(pairs)

            if tag is not None:
                return forge(tag)

        raise RuntimeError("Failed to recover a valid CMAC tag")
    finally:
        session.close()