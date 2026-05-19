"""Enumerate Windows services and resolve executable paths."""

from __future__ import annotations

import os
import re
import shlex
import subprocess
from dataclasses import dataclass
from typing import Iterator

import psutil
import win32service

@dataclass(frozen=True)
class ServiceInfo:
    name: str
    display_name: str
    state: str
    account: str
    image_path: str
    binary_path: str  # resolved .exe without arguments
    binary_dir: str
    pid: int | None


_IMAGE_PATH_RE = re.compile(r'^"([^"]+)"|^(\S+)')


def _parse_image_path(image_path: str) -> str:
    """Extract the executable path from a service ImagePath value."""
    image_path = image_path.strip()
    if not image_path:
        return ""

    if image_path.lower().startswith(r"\??\\"):
        image_path = image_path[4:]

    match = _IMAGE_PATH_RE.match(image_path)
    if match:
        candidate = match.group(1) or match.group(2)
    else:
        try:
            candidate = shlex.split(image_path, posix=False)[0]
        except ValueError:
            candidate = image_path.split()[0]

    candidate = os.path.expandvars(candidate.strip('"'))
    return os.path.normpath(candidate)


def _service_account(name: str) -> str:
    try:
        import winreg

        key_path = rf"SYSTEM\CurrentControlSet\Services\{name}"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
            try:
                obj, _ = winreg.QueryValueEx(key, "ObjectName")
                return str(obj)
            except OSError:
                return "N/A"
    except OSError:
        return "N/A"


def _enumerate_via_scm() -> Iterator[tuple[str, str, int, str]]:
    """Yield (service_name, display_name, status, image_path) from SCM."""
    scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_ENUMERATE_SERVICE)
    try:
        services = win32service.EnumServicesStatus(
            scm,
            win32service.SERVICE_WIN32,
            win32service.SERVICE_STATE_ALL,
        )
        for entry in services:
            name = entry[0]
            display = entry[1] or name
            status = entry[2][1]  # SERVICE_STATUS.CurrentState
            yield name, display, status, _image_path_from_registry(name)
    finally:
        win32service.CloseServiceHandle(scm)


def _image_path_from_registry(name: str) -> str:
    try:
        import winreg

        key_path = rf"SYSTEM\CurrentControlSet\Services\{name}"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
            image, _ = winreg.QueryValueEx(key, "ImagePath")
            return str(image)
    except OSError:
        return ""


def _state_label(status: int) -> str:
    labels = {
        win32service.SERVICE_RUNNING: "RUNNING",
        win32service.SERVICE_STOPPED: "STOPPED",
        win32service.SERVICE_PAUSED: "PAUSED",
        win32service.SERVICE_START_PENDING: "START_PENDING",
        win32service.SERVICE_STOP_PENDING: "STOP_PENDING",
    }
    return labels.get(status, f"UNKNOWN({status})")


def _pid_for_service(name: str) -> int | None:
    try:
        result = subprocess.run(
            ["sc", "queryex", name],
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        for line in result.stdout.splitlines():
            if "PID" in line.upper():
                parts = line.split(":")
                if len(parts) >= 2:
                    pid_str = parts[-1].strip()
                    if pid_str.isdigit():
                        return int(pid_str)
    except (subprocess.SubprocessError, OSError):
        pass
    return None


def list_services(running_only: bool = True) -> list[ServiceInfo]:
    """List Windows services with resolved binary paths."""
    services: list[ServiceInfo] = []

    for name, display, status, image_path in _enumerate_via_scm():
        state = _state_label(status)
        if running_only and status != win32service.SERVICE_RUNNING:
            continue

        binary = _parse_image_path(image_path)
        if not binary:
            continue

        binary_dir = os.path.dirname(binary) or binary
        pid = _pid_for_service(name) if state == "RUNNING" else None

        services.append(
            ServiceInfo(
                name=name,
                display_name=display,
                state=state,
                account=_service_account(name),
                image_path=image_path,
                binary_path=binary,
                binary_dir=os.path.normpath(binary_dir),
                pid=pid,
            )
        )

    return services


def privileged_services(services: list[ServiceInfo]) -> list[ServiceInfo]:
    """Filter to services likely running with elevated privileges."""
    privileged_accounts = (
        "localsystem",
        "nt authority\\system",
        "local service",
        "network service",
    )
    result: list[ServiceInfo] = []
    for svc in services:
        account = svc.account.lower()
        if any(p in account for p in privileged_accounts):
            result.append(svc)
            continue
        if "\\" not in account and account not in ("n/a", ""):
            # Custom service account — still potentially privileged
            result.append(svc)
    return result


def running_processes_in_directories(writable_dirs: set[str]) -> list[dict]:
    """Supplement service list with high-privilege processes whose exe dir is writable."""
    hits: list[dict] = []
    normalized = {d.lower() for d in writable_dirs}
    for proc in psutil.process_iter(["pid", "name", "exe", "username"]):
        try:
            exe = proc.info.get("exe")
            if not exe:
                continue
            exe_dir = os.path.normpath(os.path.dirname(exe)).lower()
            if exe_dir in normalized:
                hits.append(
                    {
                        "pid": proc.info["pid"],
                        "name": proc.info["name"],
                        "exe": exe,
                        "username": proc.info.get("username"),
                        "binary_dir": exe_dir,
                    }
                )
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            continue
    return hits
