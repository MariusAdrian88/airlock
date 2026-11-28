"""Advisory locks released when their file handle closes or the process exits."""

from __future__ import annotations

import errno
import os
import time
from pathlib import Path
from typing import BinaryIO


def acquire_file_lock(path: Path, *, blocking: bool = True) -> BinaryIO | None:
    # Keep the file in place so every process locks the same inode.
    handle = path.open("a+b")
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
                        handle.close()
                        return None
                    time.sleep(0.05)
        else:
            import fcntl

            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
            except BlockingIOError:
                handle.close()
                return None
        return handle
    except BaseException:
        handle.close()
        raise
