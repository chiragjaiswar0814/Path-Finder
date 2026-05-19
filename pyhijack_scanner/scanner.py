"""Core scan logic: correlate writable PATH dirs with privileged services."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from enum import Enum

from .path_parser import PathEntry, existing_directories, get_path_entries
from .permissions import WritableDirectory, find_writable_directories
from .services import ServiceInfo, list_services, privileged_services, running_processes_in_directories


class VulnerabilityKind(str, Enum):
    WRITABLE_BINARY_DIR = "writable_binary_directory"
    WRITABLE_PATH_PRECEDENCE = "writable_path_precedence"


@dataclass
class Finding:
    service_name: str
    display_name: str
    state: str
    account: str
    binary_path: str
    binary_dir: str
    writable_dir: str
    kind: VulnerabilityKind
    detail: str
    severity: str  # HIGH | MEDIUM


@dataclass
class ScanResult:
    path_entries: list[PathEntry] = field(default_factory=list)
    writable_directories: list[WritableDirectory] = field(default_factory=list)
    services_scanned: int = 0
    findings: list[Finding] = field(default_factory=list)
    process_hits: list[dict] = field(default_factory=list)


def _writable_set(writable: list[WritableDirectory]) -> set[str]:
    return {w.path.lower() for w in writable}


def _path_index_map(entries: list[PathEntry]) -> dict[str, int]:
    """Lowest search index per directory (across scopes, system before user)."""
    order = {"system": 0, "user": 1, "process": 2}
    indices: dict[str, int] = {}
    for entry in sorted(entries, key=lambda e: (order.get(e.source, 9), e.index)):
        key = entry.directory.lower()
        if key not in indices:
            indices[key] = entry.index
    return indices


def _analyze_service(
    svc: ServiceInfo,
    writable_dirs: set[str],
    writable_paths: list[WritableDirectory],
    path_indices: dict[str, int],
) -> list[Finding]:
    findings: list[Finding] = []
    binary_dir_lower = svc.binary_dir.lower()

    # 1) Service executable lives in a directory the user can write to.
    for wd in writable_paths:
        if wd.path.lower() == binary_dir_lower:
            findings.append(
                Finding(
                    service_name=svc.name,
                    display_name=svc.display_name,
                    state=svc.state,
                    account=svc.account,
                    binary_path=svc.binary_path,
                    binary_dir=svc.binary_dir,
                    writable_dir=wd.path,
                    kind=VulnerabilityKind.WRITABLE_BINARY_DIR,
                    detail=(
                        "Privileged service binary resides in a directory where the "
                        "current user has FILE_GENERIC_WRITE. An attacker could replace "
                        "the executable or plant a malicious DLL for side-by-side load."
                    ),
                    severity="HIGH",
                )
            )
            break

    # 2) Service binary directory is on PATH and an earlier writable PATH entry exists.
    system_root = os.environ.get("SystemRoot", r"C:\Windows").lower()
    if binary_dir_lower.startswith(system_root):
        return findings

    if binary_dir_lower in path_indices:
        bin_idx = path_indices[binary_dir_lower]
        best: WritableDirectory | None = None
        best_idx = bin_idx
        for wd in writable_paths:
            wd_lower = wd.path.lower()
            if wd_lower == binary_dir_lower or wd_lower not in path_indices:
                continue
            wd_idx = path_indices[wd_lower]
            if wd_idx < best_idx:
                best_idx = wd_idx
                best = wd
        if best is not None:
            findings.append(
                Finding(
                    service_name=svc.name,
                    display_name=svc.display_name,
                    state=svc.state,
                    account=svc.account,
                    binary_path=svc.binary_path,
                    binary_dir=svc.binary_dir,
                    writable_dir=best.path,
                    kind=VulnerabilityKind.WRITABLE_PATH_PRECEDENCE,
                    detail=(
                        f"Writable PATH entry '{best.path}' is ordered before the service "
                        f"binary directory on PATH. Missing DLL loads may resolve to "
                        f"attacker-controlled modules in the writable folder."
                    ),
                    severity="MEDIUM",
                )
            )

    return findings


def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple] = set()
    unique: list[Finding] = []
    for f in findings:
        key = (f.service_name, f.kind.value, f.writable_dir.lower())
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)
    return unique


def run_scan(running_only: bool = True, low_privilege_model: bool = True) -> ScanResult:
    """Execute full scan pipeline and return structured results."""
    path_entries = existing_directories(get_path_entries())
    dir_paths = [e.directory for e in path_entries]
    writable = find_writable_directories(dir_paths, low_privilege_model=low_privilege_model)
    writable_dirs = _writable_set(writable)
    path_indices = _path_index_map(path_entries)

    services = privileged_services(list_services(running_only=running_only))
    findings: list[Finding] = []

    for svc in services:
        svc_findings = _analyze_service(svc, writable_dirs, writable, path_indices)
        findings.extend(svc_findings)

    process_hits = running_processes_in_directories(writable_dirs)

    return ScanResult(
        path_entries=path_entries,
        writable_directories=writable,
        services_scanned=len(services),
        findings=_dedupe_findings(findings),
        process_hits=process_hits,
    )
