"""Private, operator-provisioned social module file I/O."""
import json
import os
from pathlib import Path
import stat
import tempfile

from social_publication import _secure_directory, _secure_file


def read_private(path: Path, limit=16384):
    _secure_directory(path.parent)
    _secure_file(path)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as f:
        s = os.fstat(f.fileno())
        if (s.st_uid != os.getuid() or not stat.S_ISREG(s.st_mode)
                or stat.S_IMODE(s.st_mode) != 0o600 or s.st_nlink != 1
                or s.st_size > limit):
            raise PermissionError("unsafe private file")
        data = f.read(limit + 1)
    if len(data) > limit:
        raise ValueError("private file too large")
    return data


def write_private_json(path: Path, data):
    """Atomic replacement within the trusted private directory, including fsync."""
    _secure_directory(path.parent)
    if os.path.lexists(path):
        _secure_file(path)
    raw = json.dumps(data, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode()
    if len(raw) > 32768:
        raise ValueError("private record too large")
    fd, name = tempfile.mkstemp(prefix=".social-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, path)
        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        if os.path.lexists(name):
            os.unlink(name)
