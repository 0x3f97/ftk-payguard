"""Fail-closed typed policy loader and validator for FTK Agent PayGuard."""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ftk_payguard.types import (
    PayGuardValidationError,
    PolicyConfigError,
    normalize_address,
    validate_address,
    validate_caip2_chain,
    validate_finite_number,
    validate_https_url,
)

if sys.version_info >= (3, 11):  # noqa: UP036
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib  # type: ignore[import-not-found]

DEFAULT_PREFLIGHT_API_URL = "https://api.ftkai.io/v1/payguard/preflight"
DEFAULT_STATE_DIR = "~/.ftk-payguard"

_REQUIRED_KEYS = frozenset({"max_tx_usd", "max_daily_usd", "allowed_chains"})
_ALLOWED_KEYS = frozenset(
    {
        "max_tx_usd",
        "max_daily_usd",
        "allowed_chains",
        "allowed_recipients",
        "denied_recipients",
        "allowed_contracts",
        "denied_contracts",
        "block_unlimited_approval",
        "block_admin_calls",
        "require_preflight_api",
        "preflight_api_url",
        "preflight_timeout_s",
        "fail_closed_on_api_error",
        "block_on_preflight_warn",
        "state_dir",
    }
)


def _validate_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise PolicyConfigError(f"{name} must be a boolean (got {type(value).__name__})")
    return value


def _validate_address_list(value: Any, name: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, (list, tuple)):
        raise PolicyConfigError(f"{name} must be a list of addresses")
    out: list[str] = []
    seen: set[str] = set()
    for item in value:
        try:
            addr = validate_address(item, name=name)
        except PayGuardValidationError as exc:
            raise PolicyConfigError(str(exc)) from exc
        norm = normalize_address(addr)
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return tuple(out)


@dataclass(frozen=True)
class PayGuardPolicy:
    """Immutable, fail-closed agent payment policy."""

    max_tx_usd: float
    max_daily_usd: float
    allowed_chains: tuple[str, ...]
    allowed_recipients: tuple[str, ...] = ()
    denied_recipients: tuple[str, ...] = ()
    allowed_contracts: tuple[str, ...] = ()
    denied_contracts: tuple[str, ...] = ()
    block_unlimited_approval: bool = True
    block_admin_calls: bool = True
    require_preflight_api: bool = False
    preflight_api_url: str = DEFAULT_PREFLIGHT_API_URL
    preflight_timeout_s: float = 3.0
    fail_closed_on_api_error: bool = True
    block_on_preflight_warn: bool = False
    state_dir: str = DEFAULT_STATE_DIR

    @property
    def resolved_state_dir(self) -> Path:
        # Never call Path.resolve() here: resolving symlinks would bypass O_NOFOLLOW protection.
        return Path(os.path.abspath(os.path.expanduser(self.state_dir)))

    @classmethod
    def from_dict(cls, data: dict[str, Any], *, allow_http_local_preflight: bool = False) -> PayGuardPolicy:
        if not isinstance(data, dict):
            raise PolicyConfigError("Policy root must be a table/mapping")

        unknown = sorted(set(data.keys()) - _ALLOWED_KEYS)
        if unknown:
            raise PolicyConfigError(f"Unknown policy keys (fail-closed): {', '.join(unknown)}")

        missing = sorted(_REQUIRED_KEYS - set(data.keys()))
        if missing:
            raise PolicyConfigError(f"Missing required policy keys: {', '.join(missing)}")

        try:
            max_tx_usd = validate_finite_number(data["max_tx_usd"], "max_tx_usd", allow_zero=False)
            max_daily_usd = validate_finite_number(data["max_daily_usd"], "max_daily_usd", allow_zero=False)
        except PayGuardValidationError as exc:
            raise PolicyConfigError(str(exc)) from exc

        if max_tx_usd > max_daily_usd:
            raise PolicyConfigError(
                f"max_tx_usd ({max_tx_usd}) cannot exceed max_daily_usd ({max_daily_usd})"
            )

        raw_chains = data["allowed_chains"]
        if not isinstance(raw_chains, (list, tuple)) or len(raw_chains) == 0:
            raise PolicyConfigError("allowed_chains must be a non-empty list of CAIP-2 chain IDs")
        chains: list[str] = []
        for c in raw_chains:
            try:
                norm_c = validate_caip2_chain(c, "allowed_chains")
            except PayGuardValidationError as exc:
                raise PolicyConfigError(str(exc)) from exc
            if norm_c not in chains:
                chains.append(norm_c)

        allowed_recipients = _validate_address_list(data.get("allowed_recipients", []), "allowed_recipients")
        denied_recipients = _validate_address_list(data.get("denied_recipients", []), "denied_recipients")
        allowed_contracts = _validate_address_list(data.get("allowed_contracts", []), "allowed_contracts")
        denied_contracts = _validate_address_list(data.get("denied_contracts", []), "denied_contracts")

        block_unlimited_approval = _validate_bool(
            data.get("block_unlimited_approval", True), "block_unlimited_approval"
        )
        block_admin_calls = _validate_bool(data.get("block_admin_calls", True), "block_admin_calls")
        require_preflight_api = _validate_bool(
            data.get("require_preflight_api", False), "require_preflight_api"
        )
        fail_closed_on_api_error = _validate_bool(
            data.get("fail_closed_on_api_error", True), "fail_closed_on_api_error"
        )
        block_on_preflight_warn = _validate_bool(
            data.get("block_on_preflight_warn", False), "block_on_preflight_warn"
        )

        preflight_api_url = validate_https_url(
            data.get("preflight_api_url", DEFAULT_PREFLIGHT_API_URL),
            name="preflight_api_url",
            allow_http_local=allow_http_local_preflight,
            resolve_dns=False,
        )
        try:
            preflight_timeout_s = validate_finite_number(
                data.get("preflight_timeout_s", 3.0),
                "preflight_timeout_s",
                allow_zero=False,
                maximum=30.0,
            )
        except PayGuardValidationError as exc:
            raise PolicyConfigError(str(exc)) from exc

        state_dir = data.get("state_dir", DEFAULT_STATE_DIR)
        if not isinstance(state_dir, str) or not state_dir.strip():
            raise PolicyConfigError("state_dir must be a non-empty path string")

        return cls(
            max_tx_usd=max_tx_usd,
            max_daily_usd=max_daily_usd,
            allowed_chains=tuple(chains),
            allowed_recipients=allowed_recipients,
            denied_recipients=denied_recipients,
            allowed_contracts=allowed_contracts,
            denied_contracts=denied_contracts,
            block_unlimited_approval=block_unlimited_approval,
            block_admin_calls=block_admin_calls,
            require_preflight_api=require_preflight_api,
            preflight_api_url=preflight_api_url,
            preflight_timeout_s=preflight_timeout_s,
            fail_closed_on_api_error=fail_closed_on_api_error,
            block_on_preflight_warn=block_on_preflight_warn,
            state_dir=state_dir.strip(),
        )

    @classmethod
    def from_toml(
        cls,
        path: str | Path,
        *,
        allow_http_local_preflight: bool = False,
    ) -> PayGuardPolicy:
        p = Path(path).expanduser()
        if not p.is_file():
            raise PolicyConfigError(f"Policy file not found: {p}")
        try:
            raw = p.read_bytes()
            parsed = tomllib.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise PolicyConfigError(f"Failed to parse policy TOML {p}: {exc}") from exc
        return cls.from_dict(parsed, allow_http_local_preflight=allow_http_local_preflight)

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "max_tx_usd": self.max_tx_usd,
            "max_daily_usd": self.max_daily_usd,
            "allowed_chains": list(self.allowed_chains),
            "allowed_recipients_count": len(self.allowed_recipients),
            "denied_recipients_count": len(self.denied_recipients),
            "allowed_contracts_count": len(self.allowed_contracts),
            "denied_contracts_count": len(self.denied_contracts),
            "block_unlimited_approval": self.block_unlimited_approval,
            "block_admin_calls": self.block_admin_calls,
            "require_preflight_api": self.require_preflight_api,
            "preflight_api_url": self.preflight_api_url,
            "fail_closed_on_api_error": self.fail_closed_on_api_error,
            "block_on_preflight_warn": self.block_on_preflight_warn,
        }
