"""Fast TCP port scanner utilities."""

from __future__ import annotations

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Iterable


COMMON_PORTS = (
    20,
    21,
    22,
    23,
    25,
    53,
    67,
    68,
    80,
    110,
    123,
    135,
    139,
    143,
    161,
    162,
    389,
    443,
    445,
    465,
    587,
    636,
    993,
    995,
    1433,
    1521,
    2049,
    2375,
    2376,
    3000,
    3306,
    3389,
    5000,
    5432,
    5601,
    5900,
    6379,
    8000,
    8080,
    8443,
    9200,
    9300,
    11211,
    27017,
)


def scan_ports(
    target: str,
    ports: Iterable[int],
    timeout: float = 0.5,
    max_workers: int = 100,
) -> dict:
    """Scan TCP ports on a target IP address."""
    ip = _validate_ip(target)
    port_list = sorted(set(ports))
    if not port_list:
        raise ValueError("At least one port must be provided.")
    if timeout <= 0:
        raise ValueError("Timeout must be greater than zero.")
    if max_workers <= 0:
        raise ValueError("Worker count must be greater than zero.")

    worker_count = min(max_workers, len(port_list))
    open_ports = []

    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = {
            executor.submit(_scan_port, str(ip), port, timeout): port
            for port in port_list
        }
        for future in as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)

    return {
        "command": "scan",
        "status": "ok",
        "target": str(ip),
        "ports_scanned": len(port_list),
        "open_ports": sorted(open_ports, key=lambda item: item["port"]),
    }


def _validate_ip(target: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Validate the target as an IP address."""
    try:
        return ipaddress.ip_address(target)
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: {target}") from exc


def _scan_port(target: str, port: int, timeout: float) -> dict | None:
    """Return port details when a TCP connection succeeds."""
    family = socket.AF_INET6 if ":" in target else socket.AF_INET

    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        if sock.connect_ex((target, port)) == 0:
            return {
                "port": port,
                "service": _service_name(port),
            }
    return None


def _service_name(port: int) -> str | None:
    """Resolve a common service name for a port when available."""
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return None
