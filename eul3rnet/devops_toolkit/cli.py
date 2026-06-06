"""CLI parser and command handlers for Eul3rNet."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from devops_toolkit import PROJECT_NAME
from devops_toolkit.encoding import base64_decode, base64_encode
from devops_toolkit.hashing import generate_hashes
from devops_toolkit.ip_lookup import lookup_ip
from devops_toolkit.passwords import check_password_strength
from devops_toolkit.scanner import COMMON_PORTS, scan_ports
from devops_toolkit.terminal import colorize


def build_parser() -> argparse.ArgumentParser:
    """Build and return the command-line parser."""
    parser = argparse.ArgumentParser(
        prog="toolkit.py",
        description=f"{PROJECT_NAME}: practical utilities for daily developer work.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print command output as JSON.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Write command output to a JSON file.",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser(
        "scan",
        help="Scan TCP ports on an IP address you own or have permission to test.",
    )
    scan.add_argument("target", help="Target IP address to scan.")
    scan.add_argument(
        "--ports",
        help="Comma-separated ports or ranges, for example: 22,80,443 or 1-1024.",
    )
    scan.add_argument(
        "--timeout",
        type=float,
        default=0.5,
        help="Socket timeout in seconds. Default: 0.5.",
    )
    scan.add_argument(
        "--workers",
        type=int,
        default=100,
        help="Maximum worker threads. Default: 100.",
    )

    ip = subparsers.add_parser("ip", help="Validate and inspect an IP address.")
    ip.add_argument("address", help="IPv4 or IPv6 address.")

    hash_cmd = subparsers.add_parser("hash", help="Generate MD5 and SHA256 hashes.")
    hash_cmd.add_argument("text", help="Text to hash.")

    password = subparsers.add_parser(
        "password-check",
        help="Evaluate password strength.",
    )
    password.add_argument("password", help="Password to evaluate.")

    base64_cmd = subparsers.add_parser(
        "base64",
        help="Encode or decode text with Base64.",
    )
    base64_subparsers = base64_cmd.add_subparsers(dest="action", required=True)
    encode = base64_subparsers.add_parser("encode", help="Base64-encode text.")
    encode.add_argument("text", help="Text to encode.")
    decode = base64_subparsers.add_parser("decode", help="Base64-decode text.")
    decode.add_argument("text", help="Text to decode.")

    return parser


def parse_ports(port_text: str | None) -> list[int]:
    """Parse comma-separated port values and ranges."""
    if not port_text:
        return list(COMMON_PORTS)

    ports: set[int] = set()
    parts = [part.strip() for part in port_text.split(",") if part.strip()]
    if not parts:
        raise ValueError("Port list cannot be empty.")

    for part in parts:
        if "-" in part:
            start_text, end_text = part.split("-", maxsplit=1)
            start = _parse_port_number(start_text)
            end = _parse_port_number(end_text)
            if start > end:
                raise ValueError(f"Invalid port range '{part}': start is greater than end.")
            ports.update(range(start, end + 1))
        else:
            ports.add(_parse_port_number(part))

    return sorted(ports)


def _parse_port_number(value: str) -> int:
    """Parse and validate a TCP port number."""
    try:
        port = int(value)
    except ValueError as exc:
        raise ValueError(f"Invalid port '{value}'. Ports must be numbers.") from exc

    if not 1 <= port <= 65535:
        raise ValueError(f"Invalid port '{value}'. Ports must be between 1 and 65535.")
    return port


def print_result(result: dict[str, Any], as_json: bool) -> None:
    """Print a result dictionary in JSON or readable text format."""
    if as_json:
        print(json.dumps(result, indent=2))
        return

    status = result.get("status")
    if status == "error":
        print(colorize(f"Error: {result['error']}", "red"), file=sys.stderr)
        return

    command = result.get("command")
    if command == "scan":
        print(colorize(f"Scan complete: {result['target']}", "cyan"))
        print(f"Ports scanned: {result['ports_scanned']}")
        open_ports = result["open_ports"]
        if open_ports:
            print(colorize("Open ports:", "green"))
            for item in open_ports:
                service = f" ({item['service']})" if item["service"] else ""
                print(f"  {item['port']}/tcp{service}")
        else:
            print(colorize("No open ports found.", "yellow"))
    elif command == "ip":
        print(colorize(f"IP lookup: {result['ip']}", "cyan"))
        print(f"Valid: {result['valid']}")
        print(f"Version: IPv{result['version']}")
        print(f"Type: {result['type']}")
        print(f"Geolocation: {result['geolocation']['status']}")
    elif command == "hash":
        print(colorize("Hashes:", "cyan"))
        print(f"MD5:    {result['md5']}")
        print(f"SHA256: {result['sha256']}")
    elif command == "password-check":
        color = {"weak": "red", "medium": "yellow", "strong": "green"}[result["strength"]]
        print(f"Strength: {colorize(result['strength'].upper(), color)}")
        print(f"Score: {result['score']}/{result['max_score']}")
        if result["feedback"]:
            print("Feedback:")
            for item in result["feedback"]:
                print(f"  - {item}")
    elif command == "base64":
        print(result["result"])


def write_output(path: Path, result: dict[str, Any]) -> None:
    """Write command output as JSON."""
    path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


def run_command(args: argparse.Namespace) -> dict[str, Any]:
    """Run the selected subcommand and return structured output."""
    if args.command == "scan":
        ports = parse_ports(args.ports)
        return scan_ports(
            target=args.target,
            ports=ports,
            timeout=args.timeout,
            max_workers=args.workers,
        )

    if args.command == "ip":
        return lookup_ip(args.address)

    if args.command == "hash":
        return {"command": "hash", "status": "ok", **generate_hashes(args.text)}

    if args.command == "password-check":
        return {
            "command": "password-check",
            "status": "ok",
            **check_password_strength(args.password),
        }

    if args.command == "base64":
        if args.action == "encode":
            result = base64_encode(args.text)
        else:
            result = base64_decode(args.text)
        return {
            "command": "base64",
            "action": args.action,
            "status": "ok",
            "result": result,
        }

    raise ValueError(f"Unknown command: {args.command}")


def main(argv: list[str] | None = None) -> int:
    """Run the CLI application."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        result = run_command(args)
        if args.output:
            write_output(args.output, result)
        print_result(result, args.json)
        return 0 if result.get("status") != "error" else 1
    except (OSError, ValueError) as exc:
        result = {"status": "error", "error": str(exc)}
        if args.output:
            write_output(args.output, result)
        print_result(result, args.json)
        return 1
