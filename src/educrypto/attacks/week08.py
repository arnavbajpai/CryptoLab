from __future__ import annotations

from urllib.parse import urljoin

import requests


def _post_json(url: str, payload: dict[str, object] | None = None) -> dict[str, object]:
    response = requests.post(url, json=payload, timeout=10)
    response.raise_for_status()
    data = response.json()
    if not isinstance(data, dict):
        raise RuntimeError("server returned an invalid JSON response")
    return data


def _recover_message(p: int, g: int, h: int, c1: int, c2: int) -> int:
    g_power = 1
    h_power = 1

    while True:
        if g_power == c1:
            return (c2 * pow(h_power, -1, p)) % p

        g_power = (g_power * g) % p
        h_power = (h_power * h) % p

        if g_power == 1:
            raise RuntimeError("ciphertext c1 is not in the expected subgroup")


def solve(base_url: str) -> str:
    """Win 30 consecutive rounds and return the exact server secret."""
    base_url = base_url.rstrip("/") + "/"
    game = _post_json(urljoin(base_url, "api/v1/games"))
    game_id = str(game["game_id"])
    p = int(str(game["p"]))
    g = int(str(game["g"]))
    h = int(str(game["h"]))

    while True:
        left, right = 1, 2
        challenge = _post_json(
            urljoin(base_url, f"api/v1/games/{game_id}/challenge"),
            {"left": str(left), "right": str(right)},
        )
        c1 = int(str(challenge["c1"]))
        c2 = int(str(challenge["c2"]))

        message = _recover_message(p, g, h, c1, c2)
        if message == left:
            guess = 0
        elif message == right:
            guess = 1
        else:
            raise RuntimeError("recovered plaintext is not one of the candidates")

        result = _post_json(
            urljoin(base_url, f"api/v1/games/{game_id}/guess"),
            {"guess": guess},
        )

        if result.get("complete") is True:
            secret = result.get("secret")
            if not isinstance(secret, str):
                raise RuntimeError("completed game did not return a secret")
            return secret

        if result.get("correct") is not True:
            raise RuntimeError("the server rejected a recovered plaintext")

        h = int(str(result["h"]))