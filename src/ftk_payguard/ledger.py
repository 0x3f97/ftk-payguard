"""Rolling 24-hour spend ledger with POSIX O_NOFOLLOW file locking and atomic 0600 persistence."""
from __future__ import annotations

import fcntl
import json
import os
import secrets
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any

from ftk_payguard._fs_safe import (
    open_regular_nofollow,
    open_state_dir_ctx,
    read_all_nofollow,
    thread_lock_for,
    write_all_fd,
)
from ftk_payguard.types import PayGuardError, validate_finite_number

ROLLING_WINDOW_SECONDS = 86_400.0


class SpendLedger:
    """Concurrency-safe, symlink-hardened rolling 24h USD spend ledger stored as atomic JSON."""

    def __init__(self, path: str | Path, *, window_seconds: float = ROLLING_WINDOW_SECONDS) -> None:
        self.path = Path(path).expanduser()
        self.lock_name = self.path.name + ".lock"
        self.window_seconds = validate_finite_number(
            window_seconds, "window_seconds", allow_zero=False
        )

    @contextmanager
    def _locked(self) -> Iterator[int]:
        with thread_lock_for(self.path), open_state_dir_ctx(self.path.parent) as dir_fd:
            lock_fd = open_regular_nofollow(
                dir_fd, self.lock_name, os.O_CREAT | os.O_RDWR, mode=0o600
            )
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
                try:
                    yield dir_fd
                finally:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)

    def _read_entries_unlocked(self, dir_fd: int, now: float) -> list[dict[str, Any]]:
        raw_bytes = read_all_nofollow(dir_fd, self.path.name)
        if raw_bytes is None:
            return []
        try:
            data = json.loads(raw_bytes.decode("utf-8"))
        except Exception as exc:
            raise PayGuardError(f"Spend ledger is corrupted (fail-closed): {exc}") from None
        if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
            raise PayGuardError("Spend ledger schema is invalid (fail-closed)")
        cutoff = now - self.window_seconds
        kept: list[dict[str, Any]] = []
        for entry in data["entries"]:
            if not isinstance(entry, dict):
                raise PayGuardError("Spend ledger entry is malformed (fail-closed)")
            ts = validate_finite_number(entry.get("ts"), "ledger.ts", allow_zero=True)
            usd = validate_finite_number(entry.get("usd"), "ledger.usd", allow_zero=True)
            if ts > cutoff:
                kept.append(
                    {
                        "ts": ts,
                        "usd": usd,
                        "intent_hash": str(entry.get("intent_hash", "")),
                    }
                )
        return kept

    def _write_entries_atomic_unlocked(self, dir_fd: int, entries: list[dict[str, Any]]) -> None:
        payload = json.dumps(
            {"version": 1, "entries": entries},
            separators=(",", ":"),
            sort_keys=True,
            allow_nan=False,
        ).encode("utf-8")
        tmp_name = f".spend_ledger.{os.getpid()}.{secrets.token_hex(8)}.tmp"
        fd = open_regular_nofollow(
            dir_fd, tmp_name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode=0o600
        )
        try:
            try:
                write_all_fd(fd, payload)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp_name, self.path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            os.fsync(dir_fd)
        except Exception:
            with suppress(OSError):
                os.unlink(tmp_name, dir_fd=dir_fd)
            raise

    def rolling_spent(self, *, now: float | None = None) -> float:
        ts_now = (
            time.time()
            if now is None
            else validate_finite_number(now, "now", allow_zero=True)
        )
        with self._locked() as dir_fd:
            entries = self._read_entries_unlocked(dir_fd, ts_now)
            return sum(float(e["usd"]) for e in entries)

    def check_and_record(
        self,
        amount_usd: float,
        max_daily_usd: float,
        intent_hash: str,
        *,
        now: float | None = None,
    ) -> tuple[bool, float, float]:
        """Atomically verify rolling 24h cap and record spend if within bounds.

        Returns:
            (recorded, new_spent_usd, remaining_usd)
        """
        usd = validate_finite_number(amount_usd, "amount_usd", allow_zero=True)
        cap = validate_finite_number(max_daily_usd, "max_daily_usd", allow_zero=False)
        ts_now = (
            time.time()
            if now is None
            else validate_finite_number(now, "now", allow_zero=True)
        )
        with self._locked() as dir_fd:
            entries = self._read_entries_unlocked(dir_fd, ts_now)
            spent = sum(float(e["usd"]) for e in entries)
            if spent + usd > cap + 1e-12:
                return False, spent, max(0.0, cap - spent)
            if usd > 0.0:
                entries.append({"ts": ts_now, "usd": usd, "intent_hash": intent_hash})
            self._write_entries_atomic_unlocked(dir_fd, entries)
            new_spent = spent + usd
            return True, new_spent, max(0.0, cap - new_spent)
