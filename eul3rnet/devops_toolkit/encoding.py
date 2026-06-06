"""Base64 encode and decode helpers."""

from __future__ import annotations

import base64
import binascii


def base64_encode(text: str) -> str:
    """Encode text as Base64."""
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def base64_decode(text: str) -> str:
    """Decode Base64 text."""
    try:
        return base64.b64decode(text.encode("ascii"), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError) as exc:
        raise ValueError("Invalid Base64 input.") from exc
