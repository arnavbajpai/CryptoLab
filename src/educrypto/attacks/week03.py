import json
from urllib.request import Request, urlopen


def _post(base_url: str, path: str, payload: dict | None = None) -> dict:
    url = f"{base_url.rstrip('/')}/{path.lstrip('/')}"

    data = None
    headers = {}

    if payload is not None:
        data = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"

    request = Request(url, data=data, headers=headers, method="POST")

    with urlopen(request, timeout=5) as response:
        return json.loads(response.read().decode())


def solve(base_url: str) -> str:
    game = _post(base_url, "/api/v1/games")
    game_id = game["game_id"]

    left = b"A" * 16
    right = b"B" * 16
    probe = left + b"x"

    while True:
        challenge = _post(
            base_url,
            f"/api/v1/games/{game_id}/challenge",
            {
                "left_hex": left.hex(),
                "right_hex": right.hex(),
            },
        )

        oracle = _post(
            base_url,
            f"/api/v1/games/{game_id}/oracle",
            {"message_hex": probe.hex()},
        )

        challenge_block = bytes.fromhex(challenge["ciphertext_hex"])[:16]
        oracle_block = bytes.fromhex(oracle["ciphertext_hex"])[:16]

        guess = 0 if challenge_block == oracle_block else 1

        result = _post(
            base_url,
            f"/api/v1/games/{game_id}/guess",
            {"guess": guess},
        )

        if not result["correct"]:
            raise RuntimeError("Incorrect challenge guess")

        if result["complete"]:
            return result["secret"]