"""Parse system and user PATH environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class PathEntry:
    """A single directory from PATH with its source scope."""

    directory: str
    source: str  # "system" | "user" | "process"
    index: int  # order within that scope (lower = searched earlier for PATH DLL loads)


def _expand(entry: str) -> str | None:
    expanded = os.path.expandvars(entry.strip().strip('"'))
    if not expanded:
        return None
    return os.path.normpath(expanded)


def _parse_scope(raw: str | None, source: str) -> list[PathEntry]:
    if not raw:
        return []
    entries: list[PathEntry] = []
    for index, part in enumerate(raw.split(os.pathsep)):
        path = _expand(part)
        if path:
            entries.append(PathEntry(directory=path, source=source, index=index))
    return entries


def get_path_entries(include_process: bool = True) -> list[PathEntry]:
    """
  Collect PATH directories from machine, user, and optionally the live process.

  Machine PATH is read from the registry when available; otherwise os.environ.
  """
    entries: list[PathEntry] = []

    system_raw = _read_registry_path(r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", "Path")
    if system_raw is None:
        system_raw = os.environ.get("Path", "")

    user_raw = _read_registry_path(r"Environment", "Path", hive_user=True)
    if user_raw is None:
        user_raw = os.environ.get("Path", "")

    entries.extend(_parse_scope(system_raw, "system"))
    entries.extend(_parse_scope(user_raw, "user"))

    if include_process:
        process_raw = os.environ.get("PATH", os.environ.get("Path", ""))
        seen = {(e.directory.lower(), e.source) for e in entries}
        for entry in _parse_scope(process_raw, "process"):
            key = (entry.directory.lower(), entry.source)
            if key not in seen:
                entries.append(entry)
                seen.add(key)

    return _dedupe_preserve_order(entries)


def _read_registry_path(subkey: str, value_name: str, hive_user: bool = False) -> str | None:
    try:
        import winreg

        hive = winreg.HKEY_CURRENT_USER if hive_user else winreg.HKEY_LOCAL_MACHINE
        with winreg.OpenKey(hive, subkey) as key:
            data, _ = winreg.QueryValueEx(key, value_name)
            return str(data) if data else None
    except OSError:
        return None


def _dedupe_preserve_order(entries: Iterable[PathEntry]) -> list[PathEntry]:
    seen: set[str] = set()
    result: list[PathEntry] = []
    for entry in entries:
        key = entry.directory.lower()
        if key in seen:
            continue
        seen.add(key)
        result.append(entry)
    return result


def existing_directories(entries: Iterable[PathEntry]) -> list[PathEntry]:
    """Return PATH entries whose directories exist on disk."""
    return [e for e in entries if os.path.isdir(e.directory)]
