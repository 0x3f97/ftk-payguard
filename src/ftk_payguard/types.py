"""Core typed models and strict fail-closed validators for FTK Agent PayGuard."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
import socket
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import urlparse

CAIP2_RE = re.compile(r"^[a-z0-9-]{3,8}:[a-zA-Z0-9_-]{1,64}$")
EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
SOLANA_ADDR_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")
HEX_CALLDATA_RE = re.compile(r"^0x([0-9a-fA-F]{2})*$")
MAX_CALLDATA_BYTES = 16_384
MAX_RESOURCE_LEN = 2048

Verdict = Literal["ALLOW", "WARN", "BLOCK"]

_DISALLOWED_HOSTS = frozenset({"localhost", "ip6-localhost", "ip6-loopback"})
_DISALLOWED_SUFFIXES = (".local", ".internal", ".localhost", ".localdomain")


class PayGuardError(Exception):
    """Base exception for FTK Agent PayGuard."""


class PolicyConfigError(PayGuardError):
    """Raised when a policy configuration is missing required fields or malformed."""


class PayGuardValidationError(PayGuardError):
    """Raised when a payment intent fails strict fail-closed input validation."""


class PayGuardBlockedError(PayGuardError):
    """Raised when PayGuard blocks a payment intent before signing."""

    def __init__(self, decision: PolicyDecision) -> None:
        self.decision = decision
        super().__init__(f"PayGuard blocked payment: {'; '.join(decision.reasons) or decision.verdict}")


def validate_finite_number(
    value: Any,
    name: str,
    *,
    allow_zero: bool = False,
    maximum: float | None = None,
) -> float:
    """Strictly validate a finite numeric value; rejects bool/NaN/Inf/overflow/strings/negatives."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PayGuardValidationError(f"{name} must be a finite number (got {type(value).__name__})")
    try:
        num = float(value)
    except (OverflowError, ValueError):
        raise PayGuardValidationError(f"{name} overflows IEEE-754 float bounds") from None
    if math.isnan(num) or math.isinf(num):
        raise PayGuardValidationError(f"{name} must be finite (NaN/Inf rejected)")
    if allow_zero:
        if num < 0.0:
            raise PayGuardValidationError(f"{name} must be >= 0")
    else:
        if num <= 0.0:
            raise PayGuardValidationError(f"{name} must be > 0")
    if maximum is not None and num > maximum:
        raise PayGuardValidationError(f"{name} exceeds maximum allowed bound ({maximum})")
    return num


def validate_caip2_chain(chain: Any, name: str = "chain") -> str:
    """Validate a CAIP-2 chain identifier (e.g. eip155:8453, solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp)."""
    if not isinstance(chain, str) or not chain.strip():
        raise PayGuardValidationError(f"{name} must be a non-empty CAIP-2 string")
    cleaned = chain.strip()
    if not CAIP2_RE.match(cleaned):
        raise PayGuardValidationError(f"{name} is not a valid CAIP-2 identifier: {cleaned!r}")
    return cleaned


def normalize_address(address: str) -> str:
    """Canonical comparison form: lowercase for 0x EVM addresses, exact case for Base58 Solana addresses."""
    if address.startswith(("0x", "0X")):
        return address.lower()
    return address


def validate_address(address: Any, chain: str | None = None, *, name: str = "address") -> str:
    """Validate an EVM (0x + 40 hex) or Solana (Base58) address."""
    if not isinstance(address, str) or not address.strip():
        raise PayGuardValidationError(f"{name} must be a non-empty address string")
    cleaned = address.strip()
    if chain is not None and chain.startswith("eip155:"):
        if not EVM_ADDR_RE.match(cleaned):
            raise PayGuardValidationError(f"{name} must be a valid 0x + 40 hex EVM address for {chain}")
        return cleaned
    if chain is not None and chain.startswith("solana:"):
        if not SOLANA_ADDR_RE.match(cleaned):
            raise PayGuardValidationError(f"{name} must be a valid Base58 Solana address for {chain}")
        return cleaned
    if EVM_ADDR_RE.match(cleaned) or SOLANA_ADDR_RE.match(cleaned):
        return cleaned
    raise PayGuardValidationError(f"{name} is not a valid EVM or Solana address: {cleaned!r}")


def validate_calldata(calldata: Any, *, name: str = "calldata") -> str | None:
    """Validate optional EVM hex calldata (even-length hex, bounded size)."""
    if calldata is None or calldata == "":
        return None
    if not isinstance(calldata, str):
        raise PayGuardValidationError(f"{name} must be a hex string starting with 0x")
    cleaned = calldata.strip()
    if not HEX_CALLDATA_RE.match(cleaned):
        raise PayGuardValidationError(f"{name} must be valid even-length hex prefixed with 0x")
    byte_len = (len(cleaned) - 2) // 2
    if byte_len > MAX_CALLDATA_BYTES:
        raise PayGuardValidationError(f"{name} exceeds max size of {MAX_CALLDATA_BYTES} bytes")
    return cleaned.lower()


def _is_public_global_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return (
        ip.is_global
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_unspecified
    )


def _is_nonstandard_ipv4(host: str) -> bool:
    """Detect decimal (2130706433), hex (0x7f000001), octal (0177.0.0.1), or shortened (127.1) IPv4."""
    try:
        packed = socket.inet_aton(host)
    except OSError:
        return False
    canonical = str(ipaddress.IPv4Address(packed))
    return host != canonical


def resolve_and_verify_public_ips(host: str, port: int, *, name: str = "url") -> None:
    """Resolve hostname via DNS and verify EVERY resolved IP is a global unicast public IP."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        raise PolicyConfigError(f"{name} host {host!r} failed DNS resolution (fail-closed)") from None
    if not infos:
        raise PolicyConfigError(f"{name} host {host!r} returned no DNS records (fail-closed)")
    for _family, _socktype, _proto, _canon, sockaddr in infos:
        addr_str = str(sockaddr[0])
        # Strip IPv6 scope ID if present (e.g. fe80::1%lo0)
        addr_clean = addr_str.split("%", 1)[0]
        if not _is_public_global_ip(addr_clean):
            raise PolicyConfigError(
                f"{name} host {host!r} resolved to disallowed non-public IP {addr_clean!r}"
            )


def validate_https_url(
    url: Any,
    *,
    name: str = "url",
    allow_http_local: bool = False,
    resolve_dns: bool = True,
) -> str:
    """Validate an HTTPS URL and reject credentials, query/fragment, non-standard IPv4, and SSRF targets."""
    if not isinstance(url, str) or not url.strip():
        raise PolicyConfigError(f"{name} must be a non-empty URL string")
    cleaned = url.strip()
    if any(ch.isspace() for ch in cleaned) or len(cleaned) > MAX_RESOURCE_LEN:
        raise PolicyConfigError(f"{name} contains whitespace or exceeds max length")
    parsed = urlparse(cleaned)
    if parsed.username or parsed.password:
        raise PolicyConfigError(f"{name} must not contain embedded credentials")
    if parsed.query or parsed.fragment:
        raise PolicyConfigError(f"{name} must not contain query parameters or fragments")

    raw_host = (parsed.hostname or "").lower()
    host = raw_host.rstrip(".")
    if not host or host.startswith(".") or ".." in host:
        raise PolicyConfigError(f"{name} must include a valid hostname")

    is_local_host = host in ("localhost", "127.0.0.1", "::1")
    if parsed.scheme == "https" or (allow_http_local and parsed.scheme == "http" and is_local_host):
        pass
    else:
        raise PolicyConfigError(f"{name} must use https:// (got {parsed.scheme!r})")

    if not allow_http_local:
        if host in _DISALLOWED_HOSTS or host.endswith(_DISALLOWED_SUFFIXES):
            raise PolicyConfigError(f"{name} host {raw_host!r} is disallowed (local/internal target)")
        if _is_nonstandard_ipv4(host):
            raise PolicyConfigError(f"{name} host {raw_host!r} uses disallowed non-standard IPv4 notation")
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        if ip is not None:
            if not _is_public_global_ip(str(ip)):
                raise PolicyConfigError(f"{name} IP address {raw_host!r} is disallowed")
        elif resolve_dns:
            port = parsed.port or 443
            resolve_and_verify_public_ips(host, port, name=name)
    return cleaned


@dataclass(frozen=True)
class PaymentIntent:
    """Normalized payment or contract-execution intent evaluated by PayGuard."""

    chain: str
    to: str
    value_usd: float
    token: str | None = None
    spender: str | None = None
    calldata: str | None = None
    x402_resource: str | None = None

    def validated(self) -> PaymentIntent:
        """Return a strictly validated and normalized copy of this intent."""
        chain = validate_caip2_chain(self.chain, "chain")
        to = validate_address(self.to, chain, name="to")
        value_usd = validate_finite_number(self.value_usd, "value_usd", allow_zero=True)
        token = (
            validate_address(self.token, chain, name="token")
            if self.token not in (None, "")
            else None
        )
        spender = (
            validate_address(self.spender, chain, name="spender")
            if self.spender not in (None, "")
            else None
        )
        calldata = validate_calldata(self.calldata, name="calldata")
        if calldata is not None and not chain.startswith("eip155:"):
            raise PayGuardValidationError("calldata is only supported on EVM (eip155:*) chains")
        x402_resource: str | None = None
        if self.x402_resource not in (None, ""):
            if not isinstance(self.x402_resource, str) or len(self.x402_resource) > MAX_RESOURCE_LEN:
                raise PayGuardValidationError("x402_resource must be a bounded string")
            x402_resource = self.x402_resource.strip()
        return PaymentIntent(
            chain=chain,
            to=to,
            value_usd=value_usd,
            token=token,
            spender=spender,
            calldata=calldata,
            x402_resource=x402_resource,
        )

    def canonical_dict(self) -> dict[str, Any]:
        return {
            "chain": self.chain,
            "to": normalize_address(self.to),
            "value_usd": round(self.value_usd, 8),
            "token": normalize_address(self.token) if self.token else None,
            "spender": normalize_address(self.spender) if self.spender else None,
            "calldata": self.calldata,
            "x402_resource": self.x402_resource,
        }

    def intent_hash(self) -> str:
        raw = json.dumps(
            self.canonical_dict(), sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class PolicyDecision:
    """Result of evaluating a PaymentIntent against a PayGuardPolicy."""

    allowed: bool
    verdict: Verdict
    reasons: tuple[str, ...] = field(default_factory=tuple)
    findings: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    intent_hash: str = ""
    daily_spent_usd: float = 0.0
    remaining_daily_usd: float = 0.0
    preflight: dict[str, Any] | None = None
    audit_entry_hash: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "verdict": self.verdict,
            "reasons": list(self.reasons),
            "findings": list(self.findings),
            "intent_hash": self.intent_hash,
            "daily_spent_usd": round(self.daily_spent_usd, 6),
            "remaining_daily_usd": round(self.remaining_daily_usd, 6),
            "preflight": self.preflight,
            "audit_entry_hash": self.audit_entry_hash,
        }
