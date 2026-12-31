"""Create files that only the current user can read, on POSIX and on Windows."""

from __future__ import annotations

import os
import secrets

WINDOWS = os.name == "nt"


def create_private(path: str) -> int:
    """Create a new file only the current user can read and return its descriptor.

    Raises FileExistsError if path already exists.
    """
    if WINDOWS:
        return _create_windows(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.fchmod(fd, 0o600)
    return fd


def replace_private(path: str, text: str, *, errors: str = "strict") -> None:
    """Write UTF-8 text to a private temporary file beside path, then move it over path."""
    target = os.path.realpath(path)
    tmp = os.path.join(os.path.dirname(target), f".lastcopy-{secrets.token_hex(8)}.tmp")
    fd = create_private(tmp)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", errors=errors) as fh:
            fh.write(text)
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _create_windows(path: str) -> int:
    from lastcopy.windows_file import create_owner_only

    return create_owner_only(path)
