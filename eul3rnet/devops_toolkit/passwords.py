"""Password strength checking helpers."""

from __future__ import annotations

import string


def check_password_strength(password: str) -> dict:
    """Score password strength using length and character diversity."""
    checks = {
        "length_8": len(password) >= 8,
        "length_12": len(password) >= 12,
        "lowercase": any(char.islower() for char in password),
        "uppercase": any(char.isupper() for char in password),
        "number": any(char.isdigit() for char in password),
        "symbol": any(char in string.punctuation for char in password),
    }
    score = sum(checks.values())

    if score <= 2:
        strength = "weak"
    elif score <= 4:
        strength = "medium"
    else:
        strength = "strong"

    return {
        "strength": strength,
        "score": score,
        "max_score": len(checks),
        "checks": checks,
        "feedback": _feedback(checks),
    }


def _feedback(checks: dict[str, bool]) -> list[str]:
    """Return actionable password improvement tips."""
    messages = []
    if not checks["length_8"]:
        messages.append("Use at least 8 characters.")
    if not checks["length_12"]:
        messages.append("Use 12 or more characters for stronger protection.")
    if not checks["lowercase"]:
        messages.append("Add lowercase letters.")
    if not checks["uppercase"]:
        messages.append("Add uppercase letters.")
    if not checks["number"]:
        messages.append("Add numbers.")
    if not checks["symbol"]:
        messages.append("Add symbols.")
    return messages
