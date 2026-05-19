#!/usr/bin/env python3
"""
PyHijack-Scanner — DLL hijacking misconfiguration diagnostic for Windows.

Scans PATH for user-writable directories and cross-references privileged
services whose executables may load attacker-controlled DLLs.
"""

from __future__ import annotations

import argparse
import socket
import sys
from pathlib import Path

from pyhijack_scanner.report import format_text_report, write_report
from pyhijack_scanner.scanner import run_scan


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Scan PATH and privileged services for DLL hijacking misconfigurations.",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        help="Write report to this file (default: print to stdout only).",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Report format when writing to file (default: text).",
    )
    parser.add_argument(
        "--include-admin-aces",
        action="store_true",
        help="Count write access granted only via Administrators/SYSTEM group membership.",
    )
    parser.add_argument(
        "--all-services",
        action="store_true",
        help="Include stopped services (default: running only).",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Only print summary line unless findings exist.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    if sys.platform != "win32":
        print("PyHijack-Scanner requires Windows.", file=sys.stderr)
        return 1

    args = _build_parser().parse_args(argv)
    result = run_scan(
        running_only=not args.all_services,
        low_privilege_model=not args.include_admin_aces,
    )

    report = format_text_report(result, host=socket.gethostname())

    if args.output:
        write_report(result, args.output, fmt=args.format)
        print(f"Report written to {args.output.resolve()}")

    if not args.quiet or result.findings:
        print(report)
    else:
        print(
            f"Scan complete: {len(result.writable_directories)} writable PATH dirs, "
            f"{len(result.findings)} findings."
        )

    return 1 if result.findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
