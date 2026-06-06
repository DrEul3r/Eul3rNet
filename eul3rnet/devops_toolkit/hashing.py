"""Hash generation helpers."""

from __future__ import annotations

import hashlib


def generate_hashes(text: str) -> dict[str, str]:
    """Generate MD5 and SHA256 hashes from text."""
    data = text.encode("utf-8")
    return {
        "text": text,
        "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }
