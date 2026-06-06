"""IP validation and lookup helpers."""

from __future__ import annotations

import ipaddress


def lookup_ip(address: str) -> dict:
    """Validate an IP address and return basic local metadata."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: {address}") from exc

    return {
        "command": "ip",
        "status": "ok",
        "ip": str(ip),
        "valid": True,
        "version": ip.version,
        "type": _classify_ip(ip),
        "is_private": ip.is_private,
        "is_loopback": ip.is_loopback,
        "is_multicast": ip.is_multicast,
        "geolocation": {
            "status": "not_configured",
            "message": "API integration can be added later without changing CLI behavior.",
        },
    }


def _classify_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    """Classify an IP address for readable output."""
    if ip.is_loopback:
        return "loopback"
    if ip.is_private:
        return "private"
    if ip.is_multicast:
        return "multicast"
    if ip.is_reserved:
        return "reserved"
    if ip.is_link_local:
        return "link-local"
    return "public"
