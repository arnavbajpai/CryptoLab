import hmac

def compare_tags(expected: bytes, supplied: bytes) -> bool:
    return hmac.compare_digest(expected, supplied)