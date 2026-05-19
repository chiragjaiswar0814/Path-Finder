"""Format scan results for console and file output."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .context import is_admin_token
from .scanner import ScanResult


def _banner(title: str, width: int = 72) -> str:
    line = "=" * width
    return f"{line}\n{title.center(width)}\n{line}"


def format_text_report(result: ScanResult, host: str | None = None) -> str:
    host = host or "localhost"
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines: list[str] = [
        _banner("PyHijack-Scanner Report"),
        f"Host: {host}",
        f"Generated: {now}",
        f"Elevated admin token: {'yes' if is_admin_token() else 'no'}",
    ]
    if is_admin_token():
        lines.append(
            "Note: Running as Administrator inflates writable PATH results. "
            "Re-run from a standard user session for realistic priv-esc assessment."
        )
    lines.extend([
        "",
        f"PATH directories scanned: {len(result.path_entries)}",
        f"User-writable PATH directories: {len(result.writable_directories)}",
        f"Privileged services analyzed: {result.services_scanned}",
        f"Potential findings: {len(result.findings)}",
        "",
    ])

    if result.writable_directories:
        lines.append("--- Writable PATH Directories ---")
        for wd in result.writable_directories:
            lines.append(f"  [WRITE] {wd.path}")
            lines.append(f"          {wd.reason}")
        lines.append("")
    else:
        lines.append("No user-writable directories found on PATH.")
        lines.append("")

    if result.findings:
        lines.append("--- Vulnerable Services ---")
        for i, f in enumerate(result.findings, 1):
            lines.append(f"\n[{i}] {f.severity} — {f.kind.value}")
            lines.append(f"    Service:     {f.service_name}")
            lines.append(f"    State:       {f.state}")
            lines.append(f"    Account:     {f.account}")
            lines.append(f"    Binary:      {f.binary_path}")
            lines.append(f"    Binary dir:  {f.binary_dir}")
            lines.append(f"    Writable:    {f.writable_dir}")
            lines.append(f"    Detail:      {f.detail}")
    else:
        lines.append("No services matched writable-directory hijack patterns.")
        lines.append("")

    if result.process_hits:
        lines.append("--- Additional Processes in Writable Directories ---")
        for hit in result.process_hits[:25]:
            lines.append(
                f"  PID {hit['pid']} {hit['name']} ({hit.get('username', '?')}) -> {hit['exe']}"
            )
        if len(result.process_hits) > 25:
            lines.append(f"  ... and {len(result.process_hits) - 25} more")
        lines.append("")

    lines.append(_banner("End of Report"))
    return "\n".join(lines)


def write_report(result: ScanResult, output_path: Path, fmt: str = "text") -> Path:
    output_path = Path(output_path)
    if fmt == "json":
        payload = {
            "generated": datetime.now(timezone.utc).isoformat(),
            "writable_directories": [
                {"path": w.path, "reason": w.reason} for w in result.writable_directories
            ],
            "findings": [
                {
                    "service_name": f.service_name,
                    "state": f.state,
                    "account": f.account,
                    "binary_path": f.binary_path,
                    "binary_dir": f.binary_dir,
                    "writable_dir": f.writable_dir,
                    "kind": f.kind.value,
                    "severity": f.severity,
                    "detail": f.detail,
                }
                for f in result.findings
            ],
            "process_hits": result.process_hits,
        }
        output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    else:
        import socket

        output_path.write_text(
            format_text_report(result, host=socket.gethostname()),
            encoding="utf-8",
        )
    return output_path
