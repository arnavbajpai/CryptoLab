import json
import urllib.request

def post(url, data):
    req = urllib.request.Request(
        url,
        data=json.dumps(data).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req) as r:

        return json.loads(r.read())

def oracle(base_url, game_id, message):
    result = post(
        f"{base_url}/api/v1/games/{game_id}/oracle",
        {"message_hex": message.hex()},
    )
    return bytes.fromhex(result["tag_hex"])

def solve(base_url: str) -> str:
    while True:
        game = post(f"{base_url}/api/v1/games", {})
        game_id = game["game_id"]
        p3 = b"\x00" * 15 + b"\x01"
        tag = oracle(base_url, game_id, b"\x00" * 31)
        c2, c3 = tag[:16], tag[16:]
        for i in range(1, 2049):
            p2 = i.to_bytes(2, "big") + b"\x00" * 14
            tag = oracle(base_url, game_id, p2 + b"\x00" * 15)
            c2_new = tag[:16]
            if c2_new[-1] != c2[-1]:
                continue
            p3_new = bytes(
                a ^ b ^ c for a, b, c in zip(p3, c2, c2_new)
            )
            message = p2 + p3_new[:-1]
            forged_tag = c2_new + c3
            result = post(
                f"{base_url}/api/v1/games/{game_id}/forge",
                {
                    "message_hex": message.hex(),
                    "tag_hex": forged_tag.hex(),
                },
            )
            if result.get("valid") and result.get("fresh"):
                return result["secret"]
        post(f"{base_url}/api/v1/games/{game_id}/reset", {})