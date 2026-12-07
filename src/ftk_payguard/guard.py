"""Core PayGuard policy engine and hardened x402 pre-sign wrapper."""
from __future__ import annotations

import base64
import inspect
import json
import re
import time
from collections.abc import Callable
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, TypeVar

from ftk_payguard.audit import AuditLog, verify_audit_log
from ftk_payguard.calldata import BURN_OR_ZERO_ADDRESSES, analyze_calldata
from ftk_payguard.ledger import SpendLedger
from ftk_payguard.policy import PayGuardPolicy
from ftk_payguard.preflight_client import PreflightClient, PreflightError
from ftk_payguard.types import (
    PayGuardBlockedError,
    PayGuardValidationError,
    PaymentIntent,
    PolicyDecision,
    Verdict,
    normalize_address,
    validate_caip2_chain,
    validate_finite_number,
)

T = TypeVar("T")

MAX_X402_HEADER_BYTES = 65_536
MAX_X402_OFFERS = 32
_UINT_STR_RE = re.compile(r"^\d+$")

# Built-in $1.00 USD stablecoin allowlist (chain -> {normalized_asset: (decimals, usd_per_unit)})
DEFAULT_USD_STABLECOIN_ASSETS: dict[str, dict[str, tuple[int, float]]] = {
    "eip155:8453": {"0x833589fcd6edb6e08f4c7c32d4f71b54bda02913": (6, 1.0)},
    "eip155:84532": {"0x036cbd53842c5426634e7929541ec2318f3dcf7e": (6, 1.0)},
    "eip155:1": {"0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48": (6, 1.0)},
    "eip155:42161": {"0xaf88d065e77c8cc2239327c5edb3a432268e5831": (6, 1.0)},
    "eip155:10": {"0x0b2c639c533813f4aa9d7837caf62653d097ff85": (6, 1.0)},
    "eip155:137": {"0x3c499c542cef5e3811e1192ce70d8cc03d5c3359": (6, 1.0)},
    "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp": {
        "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v": (6, 1.0)
    },
}


class PayGuard:
    """Fail-closed payment guardrail for autonomous AI agents."""

    def __init__(
        self,
        policy: PayGuardPolicy,
        *,
        preflight_client: PreflightClient | None = None,
        api_key: str | None = None,
    ) -> None:
        self.policy = policy
        state_dir = policy.resolved_state_dir
        self.ledger = SpendLedger(state_dir / "spend_ledger.json")
        self.audit = AuditLog(state_dir / "audit.jsonl")
        if preflight_client is not None:
            self._preflight: PreflightClient | None = preflight_client
        elif policy.require_preflight_api:
            self._preflight = PreflightClient(
                policy.preflight_api_url,
                timeout_s=policy.preflight_timeout_s,
                api_key=api_key,
            )
        else:
            self._preflight = None

    @classmethod
    def from_toml(
        cls,
        path: str | Path,
        *,
        preflight_client: PreflightClient | None = None,
        api_key: str | None = None,
    ) -> PayGuard:
        return cls(
            PayGuardPolicy.from_toml(path),
            preflight_client=preflight_client,
            api_key=api_key,
        )

    def check(
        self,
        intent: PaymentIntent,
        *,
        record_spend: bool = False,
        now: float | None = None,
    ) -> PolicyDecision:
        """Evaluate a PaymentIntent, append a tamper-evident audit entry, and return a PolicyDecision."""
        ts_now = (
            time.time()
            if now is None
            else validate_finite_number(now, "now", allow_zero=True)
        )
        try:
            clean = intent.validated()
        except PayGuardValidationError as exc:
            decision = PolicyDecision(
                allowed=False,
                verdict="BLOCK",
                reasons=(f"INVALID_INTENT: {exc}",),
                findings=({"code": "INVALID_INTENT", "severity": "CRITICAL", "message": str(exc)},),
                intent_hash="",
                daily_spent_usd=0.0,
                remaining_daily_usd=self.policy.max_daily_usd,
            )
            rec = self.audit.append(
                intent_hash="invalid",
                decision=decision.verdict,
                reasons=decision.reasons,
                ts=ts_now,
            )
            return PolicyDecision(
                allowed=decision.allowed,
                verdict=decision.verdict,
                reasons=decision.reasons,
                findings=decision.findings,
                intent_hash=decision.intent_hash,
                daily_spent_usd=decision.daily_spent_usd,
                remaining_daily_usd=decision.remaining_daily_usd,
                audit_entry_hash=rec["entry_hash"],
            )

        intent_hash = clean.intent_hash()
        reasons: list[str] = []
        findings: list[dict[str, Any]] = []
        blocked = False
        warned = False

        to_norm = normalize_address(clean.to)
        spender_norm = normalize_address(clean.spender) if clean.spender else None

        # 1. Chain allowlist
        if clean.chain not in self.policy.allowed_chains:
            blocked = True
            reasons.append(f"CHAIN_NOT_ALLOWED: {clean.chain} not in allowed_chains")
            findings.append(
                {
                    "code": "CHAIN_NOT_ALLOWED",
                    "severity": "CRITICAL",
                    "message": f"Chain {clean.chain} is not in policy allowed_chains",
                }
            )

        # 2. Static calldata analysis (collects ALL decoded spenders; never shadowed by caller spender)
        cd = analyze_calldata(clean.calldata)
        findings.extend(cd.findings)

        decoded_spenders_norm = [normalize_address(s) for s in cd.decoded_spenders]
        all_spenders: list[str] = []
        for sp in ([spender_norm] if spender_norm else []) + decoded_spenders_norm:
            if sp and sp not in all_spenders:
                all_spenders.append(sp)

        # Fail-closed if caller-supplied spender conflicts with calldata-decoded spender
        if spender_norm and decoded_spenders_norm:
            mismatched = [s for s in decoded_spenders_norm if s != spender_norm]
            if mismatched:
                blocked = True
                reasons.append(
                    f"SPENDER_CALLDATA_MISMATCH: caller spender {spender_norm} "
                    f"!= calldata spender {mismatched[0]}"
                )
                findings.append(
                    {
                        "code": "SPENDER_CALLDATA_MISMATCH",
                        "severity": "CRITICAL",
                        "message": (
                            f"Caller spender {spender_norm} conflicts with calldata-decoded "
                            f"spender {mismatched[0]} (possible shadowing attack)"
                        ),
                        "caller_spender": spender_norm,
                        "calldata_spender": mismatched[0],
                    }
                )

        # 3. Burn/zero address checks
        if to_norm in BURN_OR_ZERO_ADDRESSES:
            blocked = True
            reasons.append(f"BURN_OR_ZERO_RECIPIENT: {to_norm}")
            findings.append(
                {
                    "code": "BURN_OR_ZERO_RECIPIENT",
                    "severity": "CRITICAL",
                    "message": f"Target recipient {to_norm} is a zero/burn address",
                }
            )

        # 4. Denylist checks (ALWAYS take precedence over allowlists; check ALL spenders)
        if to_norm in self.policy.denied_recipients:
            blocked = True
            reasons.append(f"RECIPIENT_DENIED: {to_norm}")
            findings.append(
                {
                    "code": "RECIPIENT_DENIED",
                    "severity": "CRITICAL",
                    "message": f"Recipient {to_norm} is on denied_recipients",
                }
            )
        if to_norm in self.policy.denied_contracts:
            blocked = True
            reasons.append(f"CONTRACT_DENIED: {to_norm}")
            findings.append(
                {
                    "code": "CONTRACT_DENIED",
                    "severity": "CRITICAL",
                    "message": f"Contract {to_norm} is on denied_contracts",
                }
            )
        for sp in all_spenders:
            if sp in self.policy.denied_recipients:
                blocked = True
                reasons.append(f"SPENDER_DENIED: {sp}")
                findings.append(
                    {
                        "code": "SPENDER_DENIED",
                        "severity": "CRITICAL",
                        "message": f"Spender {sp} is on denied_recipients",
                    }
                )
            if sp in self.policy.denied_contracts:
                blocked = True
                reasons.append(f"SPENDER_CONTRACT_DENIED: {sp}")
                findings.append(
                    {
                        "code": "SPENDER_CONTRACT_DENIED",
                        "severity": "CRITICAL",
                        "message": f"Spender contract {sp} is on denied_contracts",
                    }
                )

        # 5. Allowlist checks (when non-empty)
        if self.policy.allowed_recipients and to_norm not in self.policy.allowed_recipients:
            blocked = True
            reasons.append(f"RECIPIENT_NOT_ALLOWED: {to_norm} not in allowed_recipients")
            findings.append(
                {
                    "code": "RECIPIENT_NOT_ALLOWED",
                    "severity": "HIGH",
                    "message": f"Recipient {to_norm} is not on allowed_recipients",
                }
            )

        is_contract_interaction = bool(clean.calldata and clean.calldata != "0x")
        if (
            self.policy.allowed_contracts
            and is_contract_interaction
            and to_norm not in self.policy.allowed_contracts
        ):
            blocked = True
            reasons.append(f"CONTRACT_NOT_ALLOWED: {to_norm} not in allowed_contracts")
            findings.append(
                {
                    "code": "CONTRACT_NOT_ALLOWED",
                    "severity": "HIGH",
                    "message": f"Contract {to_norm} is not on allowed_contracts",
                }
            )

        # 6. Unlimited approval & privileged admin call guards
        if self.policy.block_unlimited_approval and cd.is_unlimited_approval:
            blocked = True
            reasons.append(f"UNLIMITED_APPROVAL_BLOCKED: {cd.function_name or cd.selector}")
        if self.policy.block_admin_calls and cd.is_admin_call:
            blocked = True
            reasons.append(f"ADMIN_CALL_BLOCKED: {cd.function_name or cd.selector}")

        # 7. Per-transaction USD cap
        if clean.value_usd > self.policy.max_tx_usd + 1e-12:
            blocked = True
            reasons.append(
                f"MAX_TX_EXCEEDED: ${clean.value_usd:.4f} > max_tx_usd ${self.policy.max_tx_usd:.4f}"
            )
            findings.append(
                {
                    "code": "MAX_TX_EXCEEDED",
                    "severity": "CRITICAL",
                    "message": (
                        f"Payment ${clean.value_usd:.4f} exceeds per-tx cap ${self.policy.max_tx_usd:.4f}"
                    ),
                }
            )

        # 8. Rolling 24h cap preliminary check (before calling remote preflight API)
        spent_now = self.ledger.rolling_spent(now=ts_now)
        remaining_now = max(0.0, self.policy.max_daily_usd - spent_now)
        if spent_now + clean.value_usd > self.policy.max_daily_usd + 1e-12:
            blocked = True
            reasons.append(
                f"MAX_DAILY_EXCEEDED: spent ${spent_now:.4f} + ${clean.value_usd:.4f} "
                f"> max_daily_usd ${self.policy.max_daily_usd:.4f}"
            )
            findings.append(
                {
                    "code": "MAX_DAILY_EXCEEDED",
                    "severity": "CRITICAL",
                    "message": "Rolling 24h spend cap would be exceeded",
                }
            )

        # 9. Optional remote Pre-Flight Risk API (only if not already locally blocked)
        preflight_data: dict[str, Any] | None = None
        if not blocked and self.policy.require_preflight_api:
            if self._preflight is None:
                if self.policy.fail_closed_on_api_error:
                    blocked = True
                    reasons.append("PREFLIGHT_UNAVAILABLE: client not configured")
            else:
                try:
                    preflight_data = self._preflight.evaluate(clean)
                except PreflightError as exc:
                    if self.policy.fail_closed_on_api_error:
                        blocked = True
                        reasons.append(f"PREFLIGHT_API_ERROR: {exc}")
                        findings.append(
                            {
                                "code": "PREFLIGHT_API_ERROR",
                                "severity": "CRITICAL",
                                "message": str(exc),
                            }
                        )
                    else:
                        warned = True
                        reasons.append(f"PREFLIGHT_API_WARN: {exc}")
                        findings.append(
                            {
                                "code": "PREFLIGHT_API_WARN",
                                "severity": "MEDIUM",
                                "message": str(exc),
                            }
                        )
                else:
                    pf_verdict = preflight_data.get("verdict")
                    pf_findings = preflight_data.get("findings")
                    if isinstance(pf_findings, list):
                        for item in pf_findings:
                            if isinstance(item, dict):
                                findings.append(item)
                    if pf_verdict == "BLOCK":
                        blocked = True
                        reasons.append(
                            f"PREFLIGHT_BLOCKED: risk_score={preflight_data.get('risk_score')}"
                        )
                    elif pf_verdict == "WARN":
                        warned = True
                        if self.policy.block_on_preflight_warn:
                            blocked = True
                            reasons.append(
                                f"PREFLIGHT_WARN_BLOCKED: risk_score={preflight_data.get('risk_score')}"
                            )
                        else:
                            reasons.append(
                                f"PREFLIGHT_WARN: risk_score={preflight_data.get('risk_score')}"
                            )

        # 10. Atomic spend ledger reservation under flock (only when record_spend=True and not blocked)
        if not blocked and record_spend:
            recorded, spent_now, remaining_now = self.ledger.check_and_record(
                clean.value_usd,
                self.policy.max_daily_usd,
                intent_hash,
                now=ts_now,
            )
            if not recorded:
                blocked = True
                reasons.append(
                    f"MAX_DAILY_EXCEEDED: concurrent spend pushed 24h total (${spent_now:.4f}) "
                    f"over ${self.policy.max_daily_usd:.4f}"
                )
                findings.append(
                    {
                        "code": "MAX_DAILY_EXCEEDED",
                        "severity": "CRITICAL",
                        "message": "Rolling 24h spend cap exceeded under atomic lock",
                    }
                )

        verdict: Verdict = "BLOCK" if blocked else ("WARN" if warned else "ALLOW")
        allowed = not blocked

        rec = self.audit.append(
            intent_hash=intent_hash,
            decision=verdict,
            reasons=reasons,
            ts=ts_now,
        )

        return PolicyDecision(
            allowed=allowed,
            verdict=verdict,
            reasons=tuple(reasons),
            findings=tuple(findings),
            intent_hash=intent_hash,
            daily_spent_usd=spent_now,
            remaining_daily_usd=remaining_now,
            preflight=preflight_data,
            audit_entry_hash=rec["entry_hash"],
        )

    def authorize_and_record(
        self,
        intent: PaymentIntent,
        *,
        now: float | None = None,
    ) -> PolicyDecision:
        """Check policy and atomically reserve 24h spend; raises PayGuardBlockedError if blocked."""
        decision = self.check(intent, record_spend=True, now=now)
        if not decision.allowed:
            raise PayGuardBlockedError(decision)
        return decision

    def status(self, *, now: float | None = None) -> dict[str, Any]:
        """Return live policy summary, rolling 24h spend, and audit log verification status."""
        spent = self.ledger.rolling_spent(now=now)
        audit_status = verify_audit_log(self.audit.path)
        return {
            "policy": self.policy.to_summary_dict(),
            "daily_spent_usd": round(spent, 6),
            "remaining_daily_usd": round(max(0.0, self.policy.max_daily_usd - spent), 6),
            "audit_log": {
                "path": str(self.audit.path),
                **audit_status.to_dict(),
            },
        }


def _parse_uint_field(raw: Any, field_name: str) -> int:
    if isinstance(raw, bool):
        raise PayGuardValidationError(f"x402 offer {field_name} must be a non-negative integer")
    if isinstance(raw, int):
        if raw < 0:
            raise PayGuardValidationError(f"x402 offer {field_name} must be >= 0")
        return raw
    if isinstance(raw, str):
        cleaned = raw.strip()
        if not _UINT_STR_RE.match(cleaned) or len(cleaned) > 78:
            raise PayGuardValidationError(f"x402 offer {field_name} is malformed: {raw!r}")
        return int(cleaned)
    raise PayGuardValidationError(f"x402 offer {field_name} has invalid type ({type(raw).__name__})")


def _resolve_offer_asset_pricing(
    chain: str,
    asset: Any,
    asset_pricing: dict[str, dict[str, tuple[int, float]]] | None,
) -> tuple[str, int, float]:
    if not isinstance(asset, str) or not asset.strip():
        raise PayGuardValidationError("x402 offer missing required asset contract address")
    norm_asset = normalize_address(asset.strip())
    table = asset_pricing if asset_pricing is not None else DEFAULT_USD_STABLECOIN_ASSETS
    chain_map = table.get(chain)
    if not chain_map:
        raise PayGuardValidationError(f"x402 asset pricing not configured for chain {chain!r}")
    norm_chain_map = {normalize_address(k): v for k, v in chain_map.items()}
    entry = norm_chain_map.get(norm_asset)
    if entry is None:
        raise PayGuardValidationError(
            f"Unsupported/unpriced x402 asset {asset!r} on {chain} (refusing implicit $1 valuation)"
        )
    decimals, usd_per_unit = entry
    validate_finite_number(usd_per_unit, "asset_usd_per_unit", allow_zero=False)
    if isinstance(decimals, bool) or not isinstance(decimals, int) or not (0 <= decimals <= 36):
        raise PayGuardValidationError("asset decimals must be an int in [0, 36]")
    return asset.strip(), decimals, float(usd_per_unit)


def _decode_x402_payload(payment_required: dict[str, Any] | str) -> dict[str, Any]:
    if isinstance(payment_required, str):
        raw_bytes = payment_required.encode("ascii", errors="strict")
        if len(raw_bytes) > MAX_X402_HEADER_BYTES:
            raise PayGuardValidationError(
                f"PAYMENT-REQUIRED header exceeds max size ({MAX_X402_HEADER_BYTES} bytes)"
            )
        try:
            decoded = base64.b64decode(raw_bytes, validate=True)
        except Exception:
            raise PayGuardValidationError("Malformed base64 PAYMENT-REQUIRED header") from None
        if len(decoded) > MAX_X402_HEADER_BYTES:
            raise PayGuardValidationError(
                f"Decoded PAYMENT-REQUIRED exceeds max size ({MAX_X402_HEADER_BYTES} bytes)"
            )
        try:
            obj = json.loads(decoded.decode("utf-8"))
        except Exception:
            raise PayGuardValidationError("Malformed JSON in PAYMENT-REQUIRED header") from None
    elif isinstance(payment_required, dict):
        obj = payment_required
    else:
        raise PayGuardValidationError("payment_required must be a dict or base64 string")
    if not isinstance(obj, dict):
        raise PayGuardValidationError("PAYMENT-REQUIRED payload must be a JSON object")
    return obj


def _parse_single_x402_offer(
    offer: Any,
    resolved_resource: str | None,
    asset_pricing: dict[str, dict[str, tuple[int, float]]] | None,
) -> PaymentIntent:
    if not isinstance(offer, dict):
        raise PayGuardValidationError("x402 offer entry must be a JSON object")

    chain = validate_caip2_chain(offer.get("network"), "network")

    has_pay_to = "payTo" in offer and offer["payTo"] is not None
    has_pay_to_snake = "pay_to" in offer and offer["pay_to"] is not None
    if (
        has_pay_to
        and has_pay_to_snake
        and normalize_address(str(offer["payTo"])) != normalize_address(str(offer["pay_to"]))
    ):
        raise PayGuardValidationError("Conflicting payTo and pay_to in x402 offer")
    pay_to = offer["payTo"] if has_pay_to else offer.get("pay_to")

    has_amt = "amount" in offer and offer["amount"] is not None
    has_max_amt = "maxAmountRequired" in offer and offer["maxAmountRequired"] is not None
    if not has_amt and not has_max_amt:
        raise PayGuardValidationError("x402 offer missing numeric amount")

    amt_val = _parse_uint_field(offer["amount"], "amount") if has_amt else None
    max_val = _parse_uint_field(offer["maxAmountRequired"], "maxAmountRequired") if has_max_amt else None
    if amt_val is not None and max_val is not None and amt_val != max_val:
        raise PayGuardValidationError(
            f"Conflicting amount ({amt_val}) and maxAmountRequired ({max_val}) in x402 offer"
        )
    atomic = amt_val if amt_val is not None else max_val
    assert atomic is not None

    asset_str, decimals, usd_per_unit = _resolve_offer_asset_pricing(
        chain, offer.get("asset"), asset_pricing
    )
    try:
        usd_dec = (Decimal(atomic) / (Decimal(10) ** decimals)) * Decimal(str(usd_per_unit))
        value_usd = validate_finite_number(float(usd_dec), "value_usd", allow_zero=True)
    except (InvalidOperation, OverflowError, ValueError):
        raise PayGuardValidationError("x402 offer amount overflows finite USD bounds") from None

    return PaymentIntent(
        chain=chain,
        to=str(pay_to or ""),
        value_usd=value_usd,
        token=asset_str,
        x402_resource=resolved_resource,
    ).validated()


def parse_x402_offers(
    payment_required: dict[str, Any] | str,
    *,
    resource: str | None = None,
    asset_pricing: dict[str, dict[str, tuple[int, float]]] | None = None,
) -> list[tuple[dict[str, Any], PaymentIntent]]:
    """Parse and strictly validate ALL offers in an x402 PAYMENT-REQUIRED payload."""
    obj = _decode_x402_payload(payment_required)
    accepts = obj.get("accepts")
    if not isinstance(accepts, list) or not accepts:
        raise PayGuardValidationError("PAYMENT-REQUIRED missing non-empty accepts list")
    if len(accepts) > MAX_X402_OFFERS:
        raise PayGuardValidationError(
            f"PAYMENT-REQUIRED accepts list exceeds max ({MAX_X402_OFFERS} offers)"
        )

    res_obj = obj.get("resource")
    resolved_resource = resource
    if resolved_resource is None:
        if isinstance(res_obj, dict) and isinstance(res_obj.get("url"), str):
            resolved_resource = res_obj["url"]
        elif isinstance(res_obj, str):
            resolved_resource = res_obj

    parsed: list[tuple[dict[str, Any], PaymentIntent]] = []
    for offer in accepts:
        intent = _parse_single_x402_offer(offer, resolved_resource, asset_pricing)
        parsed.append((offer, intent))
    return parsed


def parse_x402_payment_required(
    payment_required: dict[str, Any] | str,
    *,
    resource: str | None = None,
    asset_pricing: dict[str, dict[str, tuple[int, float]]] | None = None,
) -> PaymentIntent:
    """Parse a single-offer x402 PAYMENT-REQUIRED payload (fails closed if multiple offers)."""
    offers = parse_x402_offers(payment_required, resource=resource, asset_pricing=asset_pricing)
    if len(offers) != 1:
        raise PayGuardValidationError(
            "PAYMENT-REQUIRED contains multiple offers; use parse_x402_offers() or X402PreSignGuard"
        )
    return offers[0][1]


class X402PreSignGuard:
    """Pre-sign wrapper ensuring PayGuard approves x402 offers BEFORE EIP-3009 signing.

    Multi-offer protection:
      - When `offer_index` is omitted on a multi-offer 402 response, EVERY offer in `accepts`
        must pass policy (preventing accepts[0] benign / accepts[1] drain swap attacks).
      - When `offer_index` is specified, that exact single offer is audited and bound (passed
        to `sign_fn(selected_offer)` when `sign_fn` accepts an argument).
    """

    def __init__(
        self,
        guard: PayGuard,
        *,
        asset_pricing: dict[str, dict[str, tuple[int, float]]] | None = None,
    ) -> None:
        self.guard = guard
        self.asset_pricing = asset_pricing

    def check_offer(
        self,
        payment_required: dict[str, Any] | str,
        *,
        resource: str | None = None,
        record_spend: bool = False,
        offer_index: int | None = None,
    ) -> PolicyDecision:
        offers = parse_x402_offers(
            payment_required, resource=resource, asset_pricing=self.asset_pricing
        )
        if offer_index is not None:
            if isinstance(offer_index, bool) or not isinstance(offer_index, int):
                raise PayGuardValidationError("offer_index must be an integer")
            if not (0 <= offer_index < len(offers)):
                raise PayGuardValidationError(f"offer_index {offer_index} out of range")
            return self.guard.check(offers[offer_index][1], record_spend=record_spend)

        if len(offers) == 1:
            return self.guard.check(offers[0][1], record_spend=record_spend)

        # Audit EVERY offer fail-closed; reserve the worst-case (highest USD) offer if all pass
        worst_idx = 0
        for idx, (_raw_offer, intent) in enumerate(offers):
            dec = self.guard.check(intent, record_spend=False)
            if not dec.allowed:
                return dec
            if intent.value_usd > offers[worst_idx][1].value_usd:
                worst_idx = idx
        if record_spend:
            return self.guard.check(offers[worst_idx][1], record_spend=True)
        return self.guard.check(offers[worst_idx][1], record_spend=False)

    def guard_and_sign(
        self,
        payment_required: dict[str, Any] | str,
        sign_fn: Callable[..., T],
        *,
        resource: str | None = None,
        offer_index: int | None = None,
    ) -> tuple[PolicyDecision, T]:
        """Validate & reserve spend via PayGuard; only invokes sign_fn if allowed."""
        offers = parse_x402_offers(
            payment_required, resource=resource, asset_pricing=self.asset_pricing
        )
        selected_offer: dict[str, Any]
        if offer_index is not None:
            if isinstance(offer_index, bool) or not isinstance(offer_index, int):
                raise PayGuardValidationError("offer_index must be an integer")
            if not (0 <= offer_index < len(offers)):
                raise PayGuardValidationError(f"offer_index {offer_index} out of range")
            selected_offer, target_intent = offers[offer_index]
            decision = self.guard.authorize_and_record(target_intent)
        elif len(offers) == 1:
            selected_offer, target_intent = offers[0]
            decision = self.guard.authorize_and_record(target_intent)
        else:
            worst_idx = 0
            for idx, (_raw_offer, intent) in enumerate(offers):
                dec = self.guard.check(intent, record_spend=False)
                if not dec.allowed:
                    raise PayGuardBlockedError(dec)
                if intent.value_usd > offers[worst_idx][1].value_usd:
                    worst_idx = idx
            selected_offer, target_intent = offers[worst_idx]
            decision = self.guard.authorize_and_record(target_intent)

        sig = inspect.signature(sign_fn)
        positional_params = [
            p
            for p in sig.parameters.values()
            if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)
        ]
        signed = sign_fn(dict(selected_offer)) if positional_params else sign_fn()
        return decision, signed
