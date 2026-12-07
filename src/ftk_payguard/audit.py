"""Tamper-evident SHA-256 hash-chained JSONL audit log for FTK Agent PayGuard (O_NOFOLLOW hardened)."""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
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

GENESIS_HASH = "0" * 64


def _compute_entry_hash(payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


@dataclass(frozen=True)
class AuditVerificationResult:
    valid: bool
    entries: int
    last_hash: str
    error: str | None = None
    corrupted_line: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "entries": self.entries,
            "last_hash": self.last_hash,
            "error": self.error,
            "corrupted_line": self.corrupted_line,
        }


class AuditLog:
    """Append-only, O_NOFOLLOW 0600-protected, SHA-256 hash-chained JSONL decision log (zero secrets)."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser()
        self.lock_name = self.path.name + ".lock"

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

    def _last_state_unlocked(self, dir_fd: int) -> tuple[int, str]:
        raw_bytes = read_all_nofollow(dir_fd, self.path.name)
        if raw_bytes is None:
            return 0, GENESIS_HASH
        last_line = ""
        count = 0
        for line in raw_bytes.decode("utf-8").splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            count += 1
            last_line = stripped
        if count == 0:
            return 0, GENESIS_HASH
        try:
            obj = json.loads(last_line)
            seq_raw = obj["seq"]
            if isinstance(seq_raw, bool) or not isinstance(seq_raw, int):
                raise ValueError("seq must be an integer")
            seq = seq_raw
            entry_hash = str(obj["entry_hash"])
        except Exception as exc:
            raise PayGuardError(f"Audit log tail is corrupted (fail-closed): {exc}") from None
        if seq != count or len(entry_hash) != 64:
            raise PayGuardError("Audit log sequence/hash invariant broken (fail-closed)")
        return seq, entry_hash

    def append(
        self,
        *,
        intent_hash: str,
        decision: str,
        reasons: list[str] | tuple[str, ...],
        ts: float | None = None,
    ) -> dict[str, Any]:
        """Append one tamper-evident decision record with O_NOFOLLOW and 0600 permissions."""
        ts_val = (
            time.time()
            if ts is None
            else validate_finite_number(ts, "ts", allow_zero=True)
        )
        now_ts = round(ts_val, 6)
        with self._locked() as dir_fd:
            last_seq, prev_hash = self._last_state_unlocked(dir_fd)
            payload = {
                "seq": last_seq + 1,
                "ts": now_ts,
                "intent_hash": str(intent_hash),
                "decision": str(decision),
                "reasons": [str(r)[:256] for r in reasons],
                "prev_hash": prev_hash,
            }
            entry_hash = _compute_entry_hash(payload)
            record = {**payload, "entry_hash": entry_hash}
            line = (
                json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
            ).encode("utf-8")
            fd = open_regular_nofollow(
                dir_fd, self.path.name, os.O_CREAT | os.O_APPEND | os.O_WRONLY, mode=0o600
            )
            try:
                write_all_fd(fd, line)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.fsync(dir_fd)
            return record


def verify_audit_log(path: str | Path) -> AuditVerificationResult:
    """Verify full sequence continuity and SHA-256 hash chain under exclusive lock + O_NOFOLLOW."""
    p = Path(path).expanduser()
    if not p.parent.exists():
        return AuditVerificationResult(valid=True, entries=0, last_hash=GENESIS_HASH)
    log = AuditLog(p)
    try:
        with log._locked() as dir_fd:
            raw_bytes = read_all_nofollow(dir_fd, p.name)
    except PayGuardError as exc:
        return AuditVerificationResult(
            valid=False,
            entries=0,
            last_hash=GENESIS_HASH,
            error=str(exc),
            corrupted_line=1,
        )
    except OSError as exc:
        return AuditVerificationResult(
            valid=False,
            entries=0,
            last_hash=GENESIS_HASH,
            error=f"Unable to read log: {exc}",
            corrupted_line=1,
        )

    if raw_bytes is None:
        return AuditVerificationResult(valid=True, entries=0, last_hash=GENESIS_HASH)

    try:
        lines = raw_bytes.decode("utf-8").splitlines()
    except UnicodeDecodeError as exc:
        return AuditVerificationResult(
            valid=False,
            entries=0,
            last_hash=GENESIS_HASH,
            error=f"Invalid UTF-8 in audit log: {exc}",
            corrupted_line=1,
        )

    prev_hash = GENESIS_HASH
    expected_seq = 1
    entries = 0

    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            return AuditVerificationResult(
                valid=False,
                entries=entries,
                last_hash=prev_hash,
                error=f"Invalid JSON at line {line_no}: {exc}",
                corrupted_line=line_no,
            )
        if not isinstance(obj, dict):
            return AuditVerificationResult(
                valid=False,
                entries=entries,
                last_hash=prev_hash,
                error=f"Line {line_no} is not a JSON object",
                corrupted_line=line_no,
            )
        required = ("seq", "ts", "intent_hash", "decision", "prev_hash", "entry_hash")
        missing = [k for k in required if k not in obj]
        if missing:
            return AuditVerificationResult(
                valid=False,
                entries=entries,
                last_hash=prev_hash,
                error=f"Line {line_no} missing fields: {', '.join(missing)}",
                corrupted_line=line_no,
            )
        seq_val = obj["seq"]
        if isinstance(seq_val, bool) or not isinstance(seq_val, int) or seq_val != expected_seq:
            return AuditVerificationResult(
                valid=False,
                entries=entries,
                last_hash=prev_hash,
                error=f"Sequence mismatch at line {line_no}: expected {expected_seq}, got {seq_val!r}",
                corrupted_line=line_no,
            )
        if obj["prev_hash"] != prev_hash:
            return AuditVerificationResult(
                valid=False,
                entries=entries,
                last_hash=prev_hash,
                error=f"prev_hash mismatch at line {line_no}: expected {prev_hash}, got {obj['prev_hash']}",
                corrupted_line=line_no,
            )
        body = {k: v for k, v in obj.items() if k != "entry_hash"}
        try:
            recomputed = _compute_entry_hash(body)
        except (TypeError, ValueError):
            return AuditVerificationResult(
                valid=False,
                entries=entries,
                last_hash=prev_hash,
                error=f"Non-canonical/NaN values detected at line {line_no}",
                corrupted_line=line_no,
            )
        if obj["entry_hash"] != recomputed:
            return AuditVerificationResult(
                valid=False,
                entries=entries,
                last_hash=prev_hash,
                error=f"entry_hash tamper detected at line {line_no}",
                corrupted_line=line_no,
            )
        prev_hash = recomputed
        expected_seq += 1
        entries += 1

    return AuditVerificationResult(valid=True, entries=entries, last_hash=prev_hash)
