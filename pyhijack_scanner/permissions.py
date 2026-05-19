"""Audit directory ACLs for write access by the current user."""

from __future__ import annotations

import os
from dataclasses import dataclass

import ntsecuritycon as con
import win32api
import win32con
import win32security

# FILE_GENERIC_WRITE from winnt.h
FILE_GENERIC_WRITE = 0x00120116

def _mask_grants_write(access_mask: int) -> bool:
    """True only when ACE grants explicit write/create rights (not read/execute overlap)."""
    if (access_mask & FILE_GENERIC_WRITE) == FILE_GENERIC_WRITE:
        return True
    if (access_mask & con.GENERIC_WRITE) == con.GENERIC_WRITE:
        return True
    write_bits = con.FILE_WRITE_DATA | con.FILE_ADD_FILE | con.FILE_APPEND_DATA
    return bool(access_mask & write_bits)


@dataclass(frozen=True)
class WritableDirectory:
    path: str
    reason: str  # e.g. "FILE_GENERIC_WRITE granted via DACL"


def _get_impersonation_token():
    process_token = win32security.OpenProcessToken(
        win32api.GetCurrentProcess(),
        win32con.TOKEN_DUPLICATE | win32con.TOKEN_QUERY,
    )
    return win32security.DuplicateToken(
        process_token,
        win32security.SecurityImpersonation,
    )


_PRIVILEGED_GROUP_SIDS = frozenset(
    {
        "S-1-5-32-544",  # Administrators
        "S-1-5-18",  # SYSTEM
        "S-1-5-19",  # Local Service
        "S-1-5-20",  # Network Service
    }
)


def _token_sid_set(token, low_privilege_model: bool = False) -> set[str]:
    """Collect user and group SIDs from an access token."""
    sids: set[str] = set()
    user_sid, _ = win32security.GetTokenInformation(token, win32security.TokenUser)
    sids.add(win32security.ConvertSidToStringSid(user_sid))
    groups = win32security.GetTokenInformation(token, win32security.TokenGroups)
    for group_sid, _attrs in groups:
        sid_str = win32security.ConvertSidToStringSid(group_sid)
        if low_privilege_model and sid_str in _PRIVILEGED_GROUP_SIDS:
            continue
        sids.add(sid_str)
    return sids


def _sid_string(sid) -> str:
    return win32security.ConvertSidToStringSid(sid)


def _ace_applies_to_token(ace_sid, token_sids: set[str]) -> bool:
    return _sid_string(ace_sid) in token_sids


def _evaluate_dacl(dacl, token_sids: set[str]) -> bool:
    """
  Walk DACL ACEs in order; return True if FILE_GENERIC_WRITE (or equivalent) is allowed.

  Deny ACEs that match the current principal remove the corresponding rights.
  """
    if dacl is None:
        return False

    granted = 0
    denied = 0

    for i in range(dacl.GetAceCount()):
        ace = dacl.GetAce(i)
        ace_type = ace[0][0]
        access_mask = ace[1]
        ace_sid = ace[2]

        if not _ace_applies_to_token(ace_sid, token_sids):
            continue

        if ace_type == con.ACCESS_DENIED_ACE_TYPE:
            if _mask_grants_write(access_mask):
                denied |= access_mask
        elif ace_type == con.ACCESS_ALLOWED_ACE_TYPE:
            if _mask_grants_write(access_mask):
                granted |= access_mask

    effective = granted & ~denied
    return _mask_grants_write(effective)


def user_can_write(path: str, low_privilege_model: bool = False) -> bool:
    """
  Return True if the current user's token is granted FILE_GENERIC_WRITE on path.

  Evaluates the DACL with win32security against the current process token.
  """
    if not os.path.exists(path):
        return False

    try:
        sd = win32security.GetNamedSecurityInfo(
            path,
            win32security.SE_FILE_OBJECT,
            win32security.DACL_SECURITY_INFORMATION,
        )
    except win32security.error:
        return False

    if sd is None:
        return False

    dacl = sd.GetSecurityDescriptorDacl()
    if dacl is None:
        # No DACL often means Everyone has full control on legacy dirs
        return os.access(path, os.W_OK)

    try:
        token = _get_impersonation_token()
        token_sids = _token_sid_set(token, low_privilege_model=low_privilege_model)
        return _evaluate_dacl(dacl, token_sids)
    except win32security.error:
        return os.access(path, os.W_OK)


def find_writable_directories(
    paths: list[str], low_privilege_model: bool = False
) -> list[WritableDirectory]:
    """Check each path; return those where the current user has FILE_GENERIC_WRITE."""
    writable: list[WritableDirectory] = []
    for path in paths:
        if user_can_write(path, low_privilege_model=low_privilege_model):
            writable.append(
                WritableDirectory(
                    path=os.path.normpath(path),
                    reason="Current user has FILE_GENERIC_WRITE (or equivalent) on directory",
                )
            )
    return writable
