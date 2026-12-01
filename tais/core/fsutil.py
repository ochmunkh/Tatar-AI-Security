"""Private-by-default file output. Transcripts hold raw requests, reports hold target replies: owner-only (0700/0600).
Best effort: chmod is a no-op on Windows (use the folder ACL there)."""
from __future__ import annotations

import os
from pathlib import Path

DIR_MODE, FILE_MODE = 0o700, 0o600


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
    except BaseException:
        raise
