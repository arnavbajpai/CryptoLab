import hmac


def compare_tags(expected: bytes, supplied: bytes) -> bool:
    """Compare two byte strings using hmac.compare_digest."""
    return hmac.compare_digest(expected, supplied)
