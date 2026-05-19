"""Runtime context helpers for scan interpretation."""

from __future__ import annotations

import ctypes


def is_admin_token() -> bool:
    """Return True if the current process token has administrative membership."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False
