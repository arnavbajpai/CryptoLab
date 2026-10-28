import requests

from educrypto.hashing import sponge_hash


def compute_hash(p, q, R, message):
    length = (p.bit_length() + 7) // 8

    digest = sponge_hash(
        R.to_bytes(length, "big") + message,
        c=8,
        digest_length=32,
        rounds=20,
    )

    return int.from_bytes(digest, "big") % q


def solve(base_url: str) -> str:
    base_url = base_url.rstrip("/")
    session = requests.Session()
    response = session.post(f"{base_url}/api/v1/games")
    response.raise_for_status()
    game = response.json()

    game_id = game["game_id"]

    p = int(game["p"])
    q = int(game["q"])
    g = int(game["g"])
    y = int(game["y"])

    oracle_url = f"{base_url}/api/v1/games/{game_id}/oracle"
    m1 = b"message1"
    m2 = b"message2"

    response = session.post(
        oracle_url,
        json={"message_hex": m1.hex()}
    )
    response.raise_for_status()
    sig1 = response.json()

    response = session.post(
        oracle_url,
        json={"message_hex": m2.hex()}
    )
    response.raise_for_status()
    sig2 = response.json()

    R1, s1 = int(sig1["R"]), int(sig1["s"])
    R2, s2 = int(sig2["R"]), int(sig2["s"])
    r1 = compute_hash(p, q, R1, m1)
    r2 = compute_hash(p, q, R2, m2)
    denominator = (r2 - r1) % q

    if denominator == 0:
        raise RuntimeError("Cannot recover key from these signatures")

    x = ((s2 - s1 - 10) * pow(denominator, -1, q)) % q
    assert pow(g, x, p) == y
    forged_message = b"forged_message"

    k = 1
    R = pow(g, k, p)

    r = compute_hash(p, q, R, forged_message)
    s = (k + r * x) % q

    response = session.post(
        f"{base_url}/api/v1/games/{game_id}/forge",
        json={
            "message_hex": forged_message.hex(),
            "R": str(R),
            "s": str(s),
        }
    )
    response.raise_for_status()

    result = response.json()

    if not result["valid"]:
        raise RuntimeError("Forgery failed")

    return result["secret"]