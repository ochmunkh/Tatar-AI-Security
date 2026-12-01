"""Private-by-default file output. Transcripts hold raw requests, reports hold target replies: owner-only (0700/0600).
Best effort. On Windows chmod does nothing, so new files get an owner-only ACL via icacls (restrict_windows_acl)."""
from __future__ import annotations

import os
from pathlib import Path

DIR_MODE, FILE_MODE = 0o700, 0o600


def restrict_windows_acl(path) -> bool:
    """Windows: drop inherited ACEs and grant only the current user (icacls). False if it did not work: the caller must
    not claim the file is private then."""
    if os.name != "nt":
        return False
    import subprocess  # nosec B404 - fixed argument list, no shell, absolute system path
    user = os.environ.get("USERNAME")
    if not user:
        return False
    try:
        exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "icacls.exe")
        r = subprocess.run([exe, str(path), "/inheritance:r", "/grant:r", f"{user}:(F)"],      # nosec B603
                           capture_output=True, timeout=15)
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def private_dir(path) -> Path:
    p = Path(path)
    existed = p.exists()
    p.mkdir(parents=True, exist_ok=True, mode=DIR_MODE)
    if not existed:                       # never loosen/tighten a directory the user already had
        try:
            os.chmod(p, DIR_MODE)
        except OSError:
            pass
    return p


def write_private(path, text: str, append: bool = False) -> None:
    flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if append else os.O_TRUNC)
    fd = os.open(str(path), flags, FILE_MODE)
    try:
        if not append:
            try:
                os.fchmod(fd, FILE_MODE)      # file may pre-exist with a looser mode
            except (AttributeError, OSError):
                pass
        with os.fdopen(fd, "a" if append else "w", encoding="utf-8", newline="") as f:
            f.write(text)
        if os.name == "nt" and not append:
            restrict_windows_acl(path)
    except BaseException:
        raise
