"""Advisory locks released when their file handle closes or the process exits."""

from __future__ import annotations

import errno
import os
import time
from pathlib import Path
from typing import BinaryIO


def acquire_file_lock(path: Path, *, blocking: bool = True, retry_s: float = 0.0) -> BinaryIO | None:
    """retry_s: with blocking=False, keep trying this long before giving up."""
    # Keep the file in place so every process locks the same inode.
    handle = path.open("a+b")
    deadline = time.monotonic() + retry_s
    try:
        if os.name == "nt":
            import msvcrt

            handle.seek(0)
            while True:
                try:
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError as e:
                    if e.errno not in (errno.EACCES, errno.EAGAIN):
                        raise
                    if not blocking:
                        if time.monotonic() < deadline:
                            time.sleep(0.02)
                            continue
                        handle.close()
                        return None
                    time.sleep(0.05)
        else:
            import fcntl

            while True:
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
                    break
                except BlockingIOError:
                    if time.monotonic() < deadline:
                        time.sleep(0.02)
                        continue
                    handle.close()
                    return None
        return handle
    except BaseException:
        handle.close()
        raise
