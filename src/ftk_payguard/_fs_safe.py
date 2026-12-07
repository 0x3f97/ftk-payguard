"""POSIX symlink-safe directory and file primitives (O_NOFOLLOW + fstat + dir_fd)."""
from __future__ import annotations

import errno
import os
import stat
import threading
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path

from ftk_payguard.types import PayGuardError

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

_THREAD_LOCKS_GUARD = threading.Lock()
_THREAD_LOCKS: dict[str, threading.Lock] = {}


def _get_thread_lock(key: str) -> threading.Lock:
    with _THREAD_LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(key)
        if lock is None:
            if len(_THREAD_LOCKS) > 512:
                _THREAD_LOCKS.clear()
            lock = threading.Lock()
            _THREAD_LOCKS[key] = lock
        return lock


@contextmanager
def thread_lock_for(path: Path) -> Iterator[None]:
    """Serialize in-process threads before acquiring POSIX flock / O_CREAT|O_NOFOLLOW."""
    lock = _get_thread_lock(str(path))
    with lock:
        yield


def _check_not_symlink(path: Path) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise PayGuardError(f"Refusing to traverse symlink path (fail-closed): {path}")


def open_safe_state_dir(dir_path: Path) -> int:
    """Ensure state_dir exists without following a symlink at target, verify owner & 0700 via dir_fd."""
    expanded = dir_path.expanduser()
    _check_not_symlink(expanded)
    if not expanded.exists():
        # Create missing parent chain safely, verifying each new/existing leaf isn't a symlink
        expanded.mkdir(parents=True, exist_ok=True, mode=0o700)
    _check_not_symlink(expanded)

    flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    try:
        dir_fd = os.open(str(expanded), flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise PayGuardError(f"State directory is a symlink or non-directory: {expanded}") from None
        raise PayGuardError(f"Unable to open state directory safely: {expanded}") from None

    try:
        st = os.fstat(dir_fd)
        if not stat.S_ISDIR(st.st_mode):
            raise PayGuardError(f"State directory is not a directory: {expanded}")
        if st.st_uid != os.getuid():
            raise PayGuardError(f"State directory owner mismatch (fail-closed): {expanded}")
        with suppress(OSError):
            os.fchmod(dir_fd, 0o700)
        return dir_fd
    except Exception:
        os.close(dir_fd)
        raise


def open_regular_nofollow(
    dir_fd: int,
    filename: str,
    flags: int,
    *,
    mode: int = 0o600,
    enforce_mode: bool = True,
) -> int:
    """Open a regular file inside dir_fd with O_NOFOLLOW + fstat S_ISREG + owner check."""
    if "/" in filename or "\\" in filename or filename in ("", ".", ".."):
        raise PayGuardError(f"Invalid state filename: {filename!r}")
    open_flags = flags | _O_NOFOLLOW | _O_CLOEXEC
    fd: int | None = None
    attempts = 3 if (flags & os.O_CREAT) else 1
    for attempt in range(attempts):
        try:
            fd = os.open(filename, open_flags, mode, dir_fd=dir_fd)
            break
        except FileNotFoundError:
            if (flags & os.O_CREAT) and attempt + 1 < attempts:
                continue
            raise
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise PayGuardError(f"Refusing to follow symlink for state file: {filename}") from None
            raise PayGuardError(f"Unable to open state file {filename!r}: {exc.strerror}") from None
    assert fd is not None

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PayGuardError(f"State file is not a regular file: {filename}")
        if st.st_uid != os.getuid():
            raise PayGuardError(f"State file owner mismatch (fail-closed): {filename}")
        if enforce_mode:
            os.fchmod(fd, mode)
        return fd
    except Exception:
        os.close(fd)
        raise


def write_all_fd(fd: int, data: bytes) -> None:
    """Write all bytes to fd handling short writes cleanly."""
    view = memoryview(data)
    total = 0
    while total < len(view):
        written = os.write(fd, view[total:])
        if written <= 0:
            raise PayGuardError("Short write failure while persisting PayGuard state")
        total += written


def read_all_nofollow(dir_fd: int, filename: str, *, max_bytes: int = 16 * 1024 * 1024) -> bytes | None:
    """Read a regular file inside dir_fd using O_NOFOLLOW; returns None if missing."""
    try:
        fd = open_regular_nofollow(dir_fd, filename, os.O_RDONLY, enforce_mode=False)
    except FileNotFoundError:
        return None
    try:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65_536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise PayGuardError(f"State file {filename!r} exceeds maximum size ({max_bytes} bytes)")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


@contextmanager
def open_state_dir_ctx(dir_path: Path) -> Iterator[int]:
    dir_fd = open_safe_state_dir(dir_path)
    try:
        yield dir_fd
    finally:
        os.close(dir_fd)
