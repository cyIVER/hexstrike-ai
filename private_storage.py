"""Validate the private file storage root before accepting file operations."""

import os
import stat
from pathlib import Path


def open_private_storage_root(path: Path) -> int:
    """Create or reuse an owner-only directory in a trusted parent such as /tmp."""
    path.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise PermissionError("File storage root must belong to the service user and have mode 0700")
    except BaseException:
        os.close(fd)
        raise
    return fd


def private_storage_root(path: Path) -> Path:
    os.close(open_private_storage_root(path))
    return path
