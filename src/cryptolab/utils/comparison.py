import hmac


def compare_tags(expected: bytes, supplied: bytes) -> bool:
    """Compare two byte strings using hmac.compare_digest.

    Args:
        expected: Reference tag.
        supplied: Tag to check.

    Returns:
        True if both tags match.
    """
    return hmac.compare_digest(expected, supplied)
