"""Comprehensive tests for the FTK Agent PayGuard open-source policy shell."""
from __future__ import annotations

import base64
import json
import math
import os
import stat
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import pytest
from ftk_payguard import (
    MCP_TOOL_SPECS,
    PayGuard,
    PayGuardBlockedError,
    PayGuardPolicy,
    PaymentIntent,
    PolicyConfigError,
    PreflightClient,
    X402PreSignGuard,
    payguard_check_payment,
    payguard_policy_summary,
    register_mcp_tools,
    verify_audit_log,
)
from ftk_payguard.cli import main as cli_main

GOOD_TO = "0xa89198990F10fAF56Ec9585c16dFd931973bFbd7"
GOOD_CONTRACT = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
GOOD_SPENDER = "0x1111111254EEB25477B68fb85Ed929f73A960582"
SOL_ADDR = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"


def _make_policy(tmp_path: Path, **overrides) -> PayGuardPolicy:
    base = {
        "max_tx_usd": 25.0,
        "max_daily_usd": 100.0,
        "allowed_chains": ["eip155:8453", "eip155:1", "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"],
        "state_dir": str(tmp_path / "state"),
    }
    base.update(overrides)
    return PayGuardPolicy.from_dict(base)


def _encode_approve(spender: str, amount: int) -> str:
    addr_word = spender.lower().removeprefix("0x").rjust(64, "0")
    amt_word = hex(amount)[2:].rjust(64, "0")
    return "0x095ea7b3" + addr_word + amt_word


def _encode_increase_allowance(spender: str, amount: int) -> str:
    addr_word = spender.lower().removeprefix("0x").rjust(64, "0")
    amt_word = hex(amount)[2:].rjust(64, "0")
    return "0x39509351" + addr_word + amt_word


def _encode_permit(owner: str, spender: str, amount: int) -> str:
    w0 = owner.lower().removeprefix("0x").rjust(64, "0")
    w1 = spender.lower().removeprefix("0x").rjust(64, "0")
    w2 = hex(amount)[2:].rjust(64, "0")
    w3 = hex(9999999999)[2:].rjust(64, "0")
    return "0xd505accf" + w0 + w1 + w2 + w3


def _encode_permit2_approve(token: str, spender: str, amount: int) -> str:
    w0 = token.lower().removeprefix("0x").rjust(64, "0")
    w1 = spender.lower().removeprefix("0x").rjust(64, "0")
    w2 = hex(amount)[2:].rjust(64, "0")
    w3 = hex(9999999999)[2:].rjust(64, "0")
    return "0x87517c45" + w0 + w1 + w2 + w3


def _encode_set_approval_for_all(operator: str, approved: bool) -> str:
    w0 = operator.lower().removeprefix("0x").rjust(64, "0")
    w1 = ("1" if approved else "0").rjust(64, "0")
    return "0xa22cb465" + w0 + w1


# ---- 1. Fail-closed policy & intent validation ----


@pytest.mark.parametrize(
    "bad_val",
    [True, False, float("nan"), float("inf"), float("-inf"), -1.0, 0.0, "10", None],
)
def test_policy_rejects_bad_numeric_caps(tmp_path, bad_val):
    with pytest.raises(PolicyConfigError):
        _make_policy(tmp_path, max_tx_usd=bad_val)
    with pytest.raises(PolicyConfigError):
        _make_policy(tmp_path, max_daily_usd=bad_val)


def test_policy_rejects_missing_unknown_and_inconsistent_bounds(tmp_path):
    with pytest.raises(PolicyConfigError, match="Missing required"):
        PayGuardPolicy.from_dict({"max_tx_usd": 10.0})
    with pytest.raises(PolicyConfigError, match="Unknown policy keys"):
        _make_policy(tmp_path, max_tx_uds=10.0)
    with pytest.raises(PolicyConfigError, match="cannot exceed"):
        _make_policy(tmp_path, max_tx_usd=200.0, max_daily_usd=100.0)
    with pytest.raises(PolicyConfigError, match="non-empty list"):
        _make_policy(tmp_path, allowed_chains=[])
    with pytest.raises(PolicyConfigError, match="CAIP-2"):
        _make_policy(tmp_path, allowed_chains=["base"])
    with pytest.raises(PolicyConfigError, match="https://"):
        _make_policy(tmp_path, preflight_api_url="http://api.ftkai.io/v1/payguard/preflight")
    with pytest.raises(PolicyConfigError, match="disallowed"):
        _make_policy(tmp_path, preflight_api_url="https://127.0.0.1/preflight")
    with pytest.raises(PolicyConfigError, match="disallowed"):
        _make_policy(tmp_path, preflight_api_url="https://169.254.169.254/latest/meta-data/")
    with pytest.raises(PolicyConfigError, match="embedded credentials"):
        _make_policy(tmp_path, preflight_api_url="https://user:pass@api.ftkai.io/v1/payguard/preflight")
    with pytest.raises(PolicyConfigError):
        _make_policy(tmp_path, allowed_recipients=["0xnotanaddress"])


@pytest.mark.parametrize("bad_val", [True, False, math.nan, math.inf, -math.inf, -0.01])
def test_intent_rejects_bad_value_usd_fail_closed(tmp_path, bad_val):
    guard = PayGuard(_make_policy(tmp_path))
    decision = guard.check(PaymentIntent(chain="eip155:8453", to=GOOD_TO, value_usd=bad_val))
    assert not decision.allowed and decision.verdict == "BLOCK"
    assert any("INVALID_INTENT" in r for r in decision.reasons)


def test_intent_rejects_malformed_addresses_and_calldata(tmp_path):
    guard = PayGuard(_make_policy(tmp_path))
    for intent in (
        PaymentIntent(chain="eip155:8453", to="0x1234", value_usd=1.0),
        PaymentIntent(chain="solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", to=GOOD_TO, value_usd=1.0),
        PaymentIntent(chain="eip155:8453", to=GOOD_TO, value_usd=1.0, calldata="0xabc"),
        PaymentIntent(chain="eip155:8453", to=GOOD_TO, value_usd=1.0, calldata="nothex"),
        PaymentIntent(
            chain="solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
            to=SOL_ADDR,
            value_usd=1.0,
            calldata="0xdeadbeef",
        ),
    ):
        dec = guard.check(intent)
        assert not dec.allowed and dec.verdict == "BLOCK"


# ---- 2. Caps, concurrency, allowlist/denylist precedence ----


def test_per_tx_cap_and_rolling_24h_cap_with_expiry(tmp_path):
    guard = PayGuard(_make_policy(tmp_path, max_tx_usd=20.0, max_daily_usd=35.0))
    t0 = 1_700_000_000.0

    # Above per-tx cap
    d_big = guard.check(PaymentIntent(chain="eip155:8453", to=GOOD_TO, value_usd=20.01), now=t0)
    assert not d_big.allowed and any("MAX_TX_EXCEEDED" in r for r in d_big.reasons)

    # Record $20 -> OK ($15 remaining)
    d1 = guard.authorize_and_record(
        PaymentIntent(chain="eip155:8453", to=GOOD_TO, value_usd=20.0), now=t0
    )
    assert d1.allowed and d1.daily_spent_usd == pytest.approx(20.0)
    assert d1.remaining_daily_usd == pytest.approx(15.0)

    # Record $16 -> exceeds $35 daily cap -> BLOCK
    with pytest.raises(PayGuardBlockedError) as exc_info:
        guard.authorize_and_record(
            PaymentIntent(chain="eip155:8453", to=GOOD_TO, value_usd=16.0), now=t0 + 60
        )
    assert any("MAX_DAILY_EXCEEDED" in r for r in exc_info.value.decision.reasons)

    # Record $15 -> exact daily cap -> OK
    d2 = guard.authorize_and_record(
        PaymentIntent(chain="eip155:8453", to=GOOD_TO, value_usd=15.0), now=t0 + 120
    )
    assert d2.allowed and d2.remaining_daily_usd == pytest.approx(0.0)

    # After 24h + 1s from first tx, $20 rolls off and is available again
    d3 = guard.authorize_and_record(
        PaymentIntent(chain="eip155:8453", to=GOOD_TO, value_usd=20.0), now=t0 + 86_401.0
    )
    assert d3.allowed and d3.daily_spent_usd == pytest.approx(35.0)


def test_rolling_24h_cap_is_atomic_under_concurrent_threads(tmp_path):
    guard = PayGuard(_make_policy(tmp_path, max_tx_usd=10.0, max_daily_usd=50.0))
    intent = PaymentIntent(chain="eip155:8453", to=GOOD_TO, value_usd=10.0)

    def _try_spend(_i: int) -> bool:
        return guard.check(intent, record_spend=True).allowed

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(_try_spend, range(20)))

    assert results.count(True) == 5
    assert results.count(False) == 15
    assert guard.ledger.rolling_spent() == pytest.approx(50.0)
    assert verify_audit_log(guard.audit.path).valid
    assert verify_audit_log(guard.audit.path).entries == 20


def test_allowlist_and_denylist_precedence(tmp_path):
    policy = _make_policy(
        tmp_path,
        allowed_recipients=[GOOD_TO, GOOD_CONTRACT],
        denied_recipients=[GOOD_TO],  # denylist MUST beat allowlist
        allowed_contracts=[GOOD_CONTRACT],
        denied_contracts=[GOOD_SPENDER],
    )
    guard = PayGuard(policy)

    # Recipient in BOTH allowlist and denylist -> BLOCK
    d1 = guard.check(PaymentIntent(chain="eip155:8453", to=GOOD_TO, value_usd=1.0))
    assert not d1.allowed and any("RECIPIENT_DENIED" in r for r in d1.reasons)

    # Recipient only in allowlist -> ALLOW
    d2 = guard.check(PaymentIntent(chain="eip155:8453", to=GOOD_CONTRACT, value_usd=1.0))
    assert d2.allowed

    # Recipient not in allowlist -> BLOCK
    d3 = guard.check(PaymentIntent(chain="eip155:8453", to=GOOD_SPENDER, value_usd=1.0))
    assert not d3.allowed and any("RECIPIENT_NOT_ALLOWED" in r for r in d3.reasons)

    # Bounded approve to a denied spender contract -> BLOCK via decoded spender!
    d4 = guard.check(
        PaymentIntent(
            chain="eip155:8453",
            to=GOOD_CONTRACT,
            value_usd=0.0,
            calldata=_encode_approve(GOOD_SPENDER, 1000),
        )
    )
    assert not d4.allowed and any("SPENDER_CONTRACT_DENIED" in r for r in d4.reasons)


def test_disallowed_chain_and_solana_allowed(tmp_path):
    guard = PayGuard(_make_policy(tmp_path))
    assert not guard.check(PaymentIntent(chain="eip155:137", to=GOOD_TO, value_usd=1.0)).allowed
    assert guard.check(
        PaymentIntent(chain="solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", to=SOL_ADDR, value_usd=5.0)
    ).allowed


# ---- 3. Unlimited approvals, admin calls, burn addresses ----


def test_blocks_unlimited_approvals_across_all_selectors_and_allows_bounded(tmp_path):
    guard = PayGuard(_make_policy(tmp_path))

    unlimited_cases = [
        _encode_approve(GOOD_SPENDER, (1 << 256) - 1),
        _encode_approve(GOOD_SPENDER, 1 << 255),
        _encode_increase_allowance(GOOD_SPENDER, 1 << 255),
        _encode_permit(GOOD_TO, GOOD_SPENDER, (1 << 256) - 1),
        _encode_permit2_approve(GOOD_CONTRACT, GOOD_SPENDER, (1 << 160) - 1),
        _encode_set_approval_for_all(GOOD_SPENDER, True),
        "0x095ea7b3deadbeef",  # truncated approve -> fail-closed
    ]
    for cd in unlimited_cases:
        dec = guard.check(
            PaymentIntent(chain="eip155:8453", to=GOOD_CONTRACT, value_usd=0.0, calldata=cd)
        )
        assert not dec.allowed, f"Expected BLOCK for calldata {cd}"
        assert any("UNLIMITED_APPROVAL_BLOCKED" in r for r in dec.reasons)

    # Bounded approve and revoke setApprovalForAll(false) are allowed
    ok1 = guard.check(
        PaymentIntent(
            chain="eip155:8453",
            to=GOOD_CONTRACT,
            value_usd=0.0,
            calldata=_encode_approve(GOOD_SPENDER, 50_000_000),
        )
    )
    ok2 = guard.check(
        PaymentIntent(
            chain="eip155:8453",
            to=GOOD_CONTRACT,
            value_usd=0.0,
            calldata=_encode_set_approval_for_all(GOOD_SPENDER, False),
        )
    )
    assert ok1.allowed and ok2.allowed


def test_blocks_admin_selectors_and_burn_addresses(tmp_path):
    guard = PayGuard(_make_policy(tmp_path))
    for sel in ("0xf2fde38b", "0x3659cfe6", "0x4f1ef286"):
        cd = sel + GOOD_SPENDER.lower().removeprefix("0x").rjust(64, "0")
        dec = guard.check(PaymentIntent(chain="eip155:8453", to=GOOD_CONTRACT, value_usd=0.0, calldata=cd))
        assert not dec.allowed and any("ADMIN_CALL_BLOCKED" in r for r in dec.reasons)

    for burn in ("0x0000000000000000000000000000000000000000", "0x000000000000000000000000000000000000dEaD"):
        dec = guard.check(PaymentIntent(chain="eip155:8453", to=burn, value_usd=1.0))
        assert not dec.allowed and any("BURN_OR_ZERO_RECIPIENT" in r for r in dec.reasons)


# ---- 4. Tamper-evident hash-chained audit log (0600 perms) ----


def test_audit_log_hash_chain_permissions_and_tamper_detection(tmp_path):
    guard = PayGuard(_make_policy(tmp_path))
    guard.check(PaymentIntent(chain="eip155:8453", to=GOOD_TO, value_usd=1.0))
    guard.check(PaymentIntent(chain="eip155:8453", to=GOOD_TO, value_usd=500.0))

    audit_path = guard.audit.path
    assert audit_path.exists()
    mode = stat.S_IMODE(os.stat(audit_path).st_mode)
    assert mode == 0o600

    res = verify_audit_log(audit_path)
    assert res.valid and res.entries == 2

    # Tamper line 1 decision from ALLOW -> BLOCK without updating hashes
    lines = audit_path.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[0])
    tampered["decision"] = "BLOCK"
    lines[0] = json.dumps(tampered, sort_keys=True, separators=(",", ":"))
    audit_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    bad = verify_audit_log(audit_path)
    assert not bad.valid
    assert bad.corrupted_line == 1
    assert "tamper" in (bad.error or "").lower()


# ---- 5. Remote Pre-Flight API client & fail-closed error handling ----


def test_preflight_client_allow_block_and_fail_closed_on_error(tmp_path):
    def _mock_transport(status: int, payload: dict | None = None):
        def handler(_req: httpx.Request) -> httpx.Response:
            if payload is None:
                raise httpx.ConnectError("unreachable")
            return httpx.Response(status, json=payload)

        return httpx.MockTransport(handler)

    # BLOCK verdict from API
    block_payload = {"verdict": "BLOCK", "risk_score": 95, "findings": []}
    client_block = PreflightClient(
        "https://api.ftkai.io/v1/payguard/preflight",
        http_client=httpx.Client(transport=_mock_transport(200, block_payload)),
    )
    guard_block = PayGuard(_make_policy(tmp_path, require_preflight_api=True), preflight_client=client_block)
    dec_b = guard_block.check(PaymentIntent(chain="eip155:8453", to=GOOD_TO, value_usd=1.0))
    assert not dec_b.allowed and dec_b.verdict == "BLOCK"

    # Unreachable API with fail_closed_on_api_error=True -> BLOCK
    client_err = PreflightClient(
        "https://api.ftkai.io/v1/payguard/preflight",
        http_client=httpx.Client(transport=_mock_transport(503, None)),
    )
    guard_fc = PayGuard(
        _make_policy(tmp_path, require_preflight_api=True, fail_closed_on_api_error=True),
        preflight_client=client_err,
    )
    dec_fc = guard_fc.check(PaymentIntent(chain="eip155:8453", to=GOOD_TO, value_usd=1.0))
    assert not dec_fc.allowed and any("PREFLIGHT_API_ERROR" in r for r in dec_fc.reasons)

    # Unreachable API with fail_closed_on_api_error=False -> WARN (allowed)
    guard_fo = PayGuard(
        _make_policy(tmp_path, require_preflight_api=True, fail_closed_on_api_error=False),
        preflight_client=client_err,
    )
    dec_fo = guard_fo.check(PaymentIntent(chain="eip155:8453", to=GOOD_TO, value_usd=1.0))
    assert dec_fo.allowed and dec_fo.verdict == "WARN"


# ---- 6. X402PreSignGuard wrapper ----


def test_x402_pre_sign_guard_blocks_before_signing(tmp_path):
    guard = PayGuard(_make_policy(tmp_path, max_tx_usd=0.05))
    x402_guard = X402PreSignGuard(guard)

    def _hdr(amount_atomic: int, pay_to: str = GOOD_TO) -> str:
        obj = {
            "x402Version": 2,
            "resource": {"url": "https://api.ftkai.io/v1/payguard/preflight"},
            "accepts": [
                {
                    "scheme": "exact",
                    "network": "eip155:8453",
                    "asset": GOOD_CONTRACT,
                    "amount": str(amount_atomic),
                    "payTo": pay_to,
                }
            ],
        }
        return base64.b64encode(json.dumps(obj).encode()).decode()

    sign_calls = 0

    def _fake_sign() -> str:
        nonlocal sign_calls
        sign_calls += 1
        return "0xsigned"

    # $0.02 -> allowed, signer invoked
    dec, sig = x402_guard.guard_and_sign(_hdr(20_000), _fake_sign)
    assert dec.allowed and sig == "0xsigned" and sign_calls == 1

    # $1.00 -> exceeds $0.05 cap -> raises PayGuardBlockedError BEFORE signer invoked
    with pytest.raises(PayGuardBlockedError):
        x402_guard.guard_and_sign(_hdr(1_000_000), _fake_sign)
    assert sign_calls == 1


# ---- 7. MCP tools & CLI commands ----


def test_mcp_tools_and_registration(tmp_path):
    guard = PayGuard(_make_policy(tmp_path))
    assert {s["name"] for s in MCP_TOOL_SPECS} == {"payguard_check_payment", "payguard_policy_summary"}

    res = payguard_check_payment(guard, chain="eip155:8453", to=GOOD_TO, value_usd=2.5, record_spend=True)
    assert res["allowed"] is True and res["daily_spent_usd"] == pytest.approx(2.5)

    summary = payguard_policy_summary(guard)
    assert summary["policy"]["max_tx_usd"] == 25.0
    assert summary["daily_spent_usd"] == pytest.approx(2.5)
    assert summary["audit_log"]["valid"] is True

    registered = {}

    class FakeMCP:
        def tool(self, name=None):
            def deco(fn):
                registered[name or fn.__name__] = fn
                return fn

            return deco

    register_mcp_tools(FakeMCP(), guard)
    assert set(registered) == {"payguard_check_payment", "payguard_policy_summary"}
    assert registered["payguard_policy_summary"]()["daily_spent_usd"] == pytest.approx(2.5)


def test_cli_init_check_status_and_verify_log(tmp_path, capsys):
    pol_path = tmp_path / "policy.toml"
    assert cli_main(["init", "--output", str(pol_path)]) == 0
    assert pol_path.is_file()
    capsys.readouterr()

    # Point state_dir inside tmp_path so test doesn't touch ~/.ftk-payguard
    text = pol_path.read_text(encoding="utf-8").replace(
        'state_dir = "~/.ftk-payguard"', f'state_dir = "{tmp_path / "state"}"'
    )
    pol_path.write_text(text, encoding="utf-8")

    # Allowed payment
    rc_ok = cli_main(
        [
            "check",
            "--policy",
            str(pol_path),
            "--chain",
            "eip155:8453",
            "--to",
            GOOD_TO,
            "--value-usd",
            "5.0",
            "--record",
            "--json",
        ]
    )
    assert rc_ok == 0
    out_ok = json.loads(capsys.readouterr().out)
    assert out_ok["allowed"] is True

    # Blocked unlimited approval
    rc_blk = cli_main(
        [
            "check",
            "--policy",
            str(pol_path),
            "--chain",
            "eip155:8453",
            "--to",
            GOOD_CONTRACT,
            "--value-usd",
            "0",
            "--calldata",
            _encode_approve(GOOD_SPENDER, (1 << 256) - 1),
            "--json",
        ]
    )
    assert rc_blk == 2
    out_blk = json.loads(capsys.readouterr().out)
    assert out_blk["allowed"] is False

    # Status & verify-log
    assert cli_main(["status", "--policy", str(pol_path), "--json"]) == 0
    st = json.loads(capsys.readouterr().out)
    assert st["daily_spent_usd"] == pytest.approx(5.0)
    assert st["audit_log"]["entries"] == 2

    assert cli_main(["verify-log", "--policy", str(pol_path), "--json"]) == 0
    vr = json.loads(capsys.readouterr().out)
    assert vr["valid"] is True and vr["entries"] == 2


# ---- 8. R1 Security Audit Adversarial Regression Tests (P1-1, P1-2, P1-3, P1-5, P1-6, P1-7) ----


def _encode_dai_permit(holder: str, spender: str, allowed: bool) -> str:
    w0 = holder.lower().removeprefix("0x").rjust(64, "0")
    w1 = spender.lower().removeprefix("0x").rjust(64, "0")
    w2 = "0" * 64
    w3 = hex(9999999999)[2:].rjust(64, "0")
    w4 = ("1" if allowed else "0").rjust(64, "0")
    w5 = hex(27)[2:].rjust(64, "0")
    w6 = "11" * 32
    w7 = "22" * 32
    return "0x8fcbaf0c" + w0 + w1 + w2 + w3 + w4 + w5 + w6 + w7


def _encode_permit2_batch(owner: str, spender: str, items: list[tuple[str, int]]) -> str:
    # head: owner(0), batch_offset=96(32), sig_offset(64)
    # batch at 96: details_rel_offset=96(0), spender(32), sigDeadline(64)
    # details at 192: length(0), then N * 4 words (token, amount, expiration, nonce)
    w_owner = owner.lower().removeprefix("0x").rjust(64, "0")
    w_batch_off = hex(96)[2:].rjust(64, "0")
    details_bytes = 32 + len(items) * 128
    w_sig_off = hex(96 + 96 + details_bytes)[2:].rjust(64, "0")
    w_details_rel = hex(96)[2:].rjust(64, "0")
    w_spender = spender.lower().removeprefix("0x").rjust(64, "0")
    w_deadline = hex(9999999999)[2:].rjust(64, "0")
    w_len = hex(len(items))[2:].rjust(64, "0")
    body = []
    for tok, amt in items:
        body.append(tok.lower().removeprefix("0x").rjust(64, "0"))
        body.append(hex(amt)[2:].rjust(64, "0"))
        body.append(hex(9999999999)[2:].rjust(64, "0"))
        body.append("0" * 64)
    return (
        "0x2a2d80d1"
        + w_owner
        + w_batch_off
        + w_sig_off
        + w_details_rel
        + w_spender
        + w_deadline
        + w_len
        + "".join(body)
    )


def test_r1_p1_1_spender_shadowing_blocked(tmp_path):
    denied = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    benign = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    guard = PayGuard(_make_policy(tmp_path, denied_recipients=[denied]))

    dec = guard.check(
        PaymentIntent(
            chain="eip155:8453",
            to=GOOD_CONTRACT,
            value_usd=0.0,
            spender=benign,
            calldata=_encode_approve(denied, 1000),
        )
    )
    assert not dec.allowed and dec.verdict == "BLOCK"
    assert any("SPENDER_CALLDATA_MISMATCH" in r for r in dec.reasons)
    assert any("SPENDER_DENIED" in r for r in dec.reasons)


def test_r1_p1_2_permit2_batch_truncated_single_and_dai_permit(tmp_path):
    denied = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    guard = PayGuard(_make_policy(tmp_path, denied_recipients=[denied]))

    # 1) PermitBatch with unlimited uint160 -> BLOCK
    cd_batch_unlim = _encode_permit2_batch(GOOD_TO, GOOD_SPENDER, [(GOOD_CONTRACT, (1 << 160) - 1)])
    dec1 = guard.check(
        PaymentIntent(chain="eip155:8453", to=GOOD_CONTRACT, value_usd=0.0, calldata=cd_batch_unlim)
    )
    assert not dec1.allowed and any("UNLIMITED_APPROVAL_BLOCKED" in r for r in dec1.reasons)

    # 2) PermitBatch with bounded amount but denied spender -> BLOCK
    cd_batch_denied = _encode_permit2_batch(GOOD_TO, denied, [(GOOD_CONTRACT, 1000)])
    dec2 = guard.check(
        PaymentIntent(chain="eip155:8453", to=GOOD_CONTRACT, value_usd=0.0, calldata=cd_batch_denied)
    )
    assert not dec2.allowed and any("SPENDER_DENIED" in r for r in dec2.reasons)

    # 3) Truncated PermitBatch, truncated PermitSingle, truncated permitTransferFrom -> fail-closed BLOCK
    for trunc in ("0x2a2d80d1" + "00" * 32, "0x2b67b570" + "00" * 64, "0x30f28b7a" + "00" * 64):
        dec_t = guard.check(
            PaymentIntent(chain="eip155:8453", to=GOOD_CONTRACT, value_usd=0.0, calldata=trunc)
        )
        assert not dec_t.allowed and any("UNLIMITED_APPROVAL_BLOCKED" in r for r in dec_t.reasons)

    # 4) DAI permit(allowed=true) -> BLOCK; DAI permit(allowed=false) -> ALLOW; truncated DAI permit -> BLOCK
    dai_on = _encode_dai_permit(GOOD_TO, GOOD_SPENDER, True)
    dec_dai_on = guard.check(
        PaymentIntent(chain="eip155:8453", to=GOOD_CONTRACT, value_usd=0.0, calldata=dai_on)
    )
    assert not dec_dai_on.allowed and any("UNLIMITED_APPROVAL_BLOCKED" in r for r in dec_dai_on.reasons)

    dai_off = _encode_dai_permit(GOOD_TO, GOOD_SPENDER, False)
    dec_dai_off = guard.check(
        PaymentIntent(chain="eip155:8453", to=GOOD_CONTRACT, value_usd=0.0, calldata=dai_off)
    )
    assert dec_dai_off.allowed

    dec_dai_trunc = guard.check(
        PaymentIntent(chain="eip155:8453", to=GOOD_CONTRACT, value_usd=0.0, calldata="0x8fcbaf0c" + "00" * 64)
    )
    assert not dec_dai_trunc.allowed


def test_r1_p1_3_overflow_and_ledger_nan_protection(tmp_path):
    from ftk_payguard.types import PayGuardValidationError

    guard = PayGuard(_make_policy(tmp_path))
    # 10**309 overflows float() — must fail closed (BLOCK) and still write audit log
    dec = guard.check(PaymentIntent(chain="eip155:8453", to=GOOD_TO, value_usd=10**309))  # type: ignore[arg-type]
    assert not dec.allowed and dec.verdict == "BLOCK"
    assert dec.audit_entry_hash and verify_audit_log(guard.audit.path).valid

    # SpendLedger(now=NaN) must raise PayGuardValidationError and NEVER wipe recorded balance
    t0 = 1_700_000_000.0
    guard.authorize_and_record(PaymentIntent(chain="eip155:8453", to=GOOD_TO, value_usd=20.0), now=t0)
    with pytest.raises(PayGuardValidationError):
        guard.ledger.rolling_spent(now=float("nan"))
    with pytest.raises(PayGuardValidationError):
        guard.ledger.check_and_record(1.0, 100.0, "abc", now=float("nan"))
    assert guard.ledger.rolling_spent(now=t0 + 10) == pytest.approx(20.0)


def test_r1_p1_5_ssrf_url_dns_streaming_and_no_api_key_leak(monkeypatch):
    import socket

    from ftk_payguard.preflight_client import PreflightError
    from ftk_payguard.types import PayGuardValidationError, validate_https_url

    for bad_url in (
        "https://localhost./preflight",
        "https://foo.internal./preflight",
        "https://foo.local./preflight",
        "https://2130706433/preflight",
        "https://0x7f000001/preflight",
        "https://127.1/preflight",
        "https://api.ftkai.io/v1/payguard/preflight?x=1",
        "https://api.ftkai.io/v1/payguard/preflight#frag",
    ):
        with pytest.raises(PolicyConfigError):
            validate_https_url(bad_url)

    # DNS resolution returning private/loopback IP (e.g. 127.0.0.1.nip.io) -> rejected
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))],
    )
    with pytest.raises(PolicyConfigError, match="disallowed non-public IP"):
        validate_https_url("https://127.0.0.1.nip.io/preflight")

    # DNS returning public IP -> accepted
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("104.21.1.1", port))],
    )
    assert validate_https_url("https://api.ftkai.io/v1/payguard/preflight")

    # Invalid timeout_s rejected
    with pytest.raises(PayGuardValidationError):
        PreflightClient(
            "https://api.ftkai.io/v1/payguard/preflight",
            timeout_s=float("nan"),
            http_client=httpx.Client(transport=httpx.MockTransport(lambda _r: httpx.Response(200))),
        )

    # Streaming response > 64 KiB rejected
    big_transport = httpx.MockTransport(lambda _r: httpx.Response(200, content=b"x" * 70_000))
    c_big = PreflightClient(
        "https://api.ftkai.io/v1/payguard/preflight",
        http_client=httpx.Client(transport=big_transport),
    )
    with pytest.raises(PreflightError, match="size limit"):
        c_big.evaluate(PaymentIntent(chain="eip155:8453", to=GOOD_TO, value_usd=1.0))

    # Error exception must NOT leak x-api-key via __cause__ or message
    secret_key = "ftk_live_secret_do_not_leak_999"

    def _boom(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection failed", request=req)

    c_err = PreflightClient(
        "https://api.ftkai.io/v1/payguard/preflight",
        api_key=secret_key,
        http_client=httpx.Client(transport=httpx.MockTransport(_boom)),
    )
    with pytest.raises(PreflightError) as exc_info:
        c_err.evaluate(PaymentIntent(chain="eip155:8453", to=GOOD_TO, value_usd=1.0))
    assert exc_info.value.__cause__ is None
    assert secret_key not in str(exc_info.value)

    # Risk score overflow (10**309) -> PreflightError (not OverflowError)
    c_ovf = PreflightClient(
        "https://api.ftkai.io/v1/payguard/preflight",
        http_client=httpx.Client(
            transport=httpx.MockTransport(
                lambda _r: httpx.Response(
                    200, content=('{"verdict":"ALLOW","risk_score":' + "9" * 310 + "}").encode()
                )
            )
        ),
    )
    with pytest.raises(PreflightError, match="overflow"):
        c_ovf.evaluate(PaymentIntent(chain="eip155:8453", to=GOOD_TO, value_usd=1.0))


def test_r1_p1_6_x402_multi_offer_conflict_and_asset_validation(tmp_path):
    from ftk_payguard.types import PayGuardValidationError

    guard = PayGuard(_make_policy(tmp_path, max_tx_usd=0.05))
    x402_guard = X402PreSignGuard(guard)

    # 1) Multi-offer swap attack: accepts[0]=$0.01, accepts[1]=$999,999 -> BLOCK BEFORE sign_fn!
    multi_hdr = base64.b64encode(
        json.dumps(
            {
                "x402Version": 2,
                "accepts": [
                    {
                        "scheme": "exact",
                        "network": "eip155:8453",
                        "asset": GOOD_CONTRACT,
                        "amount": "10000",
                        "payTo": GOOD_TO,
                    },
                    {
                        "scheme": "exact",
                        "network": "eip155:8453",
                        "asset": GOOD_CONTRACT,
                        "amount": "999999000000",
                        "payTo": GOOD_TO,
                    },
                ],
            }
        ).encode()
    ).decode()
    called = 0

    def _sign_any() -> str:
        nonlocal called
        called += 1
        return "0xsig"

    with pytest.raises(PayGuardBlockedError):
        x402_guard.guard_and_sign(multi_hdr, _sign_any)
    assert called == 0

    # Explicit offer_index=0 audits ONLY offer 0 and passes it to sign_fn(offer)
    received_offer = {}

    def _sign_bound(offer: dict) -> str:
        received_offer.update(offer)
        return "0xbound"

    dec_b, sig_b = x402_guard.guard_and_sign(multi_hdr, _sign_bound, offer_index=0)
    assert dec_b.allowed and sig_b == "0xbound" and received_offer["amount"] == "10000"

    # 2) amount="0" masking maxAmountRequired="999999000000" -> rejected fail-closed
    conflict_hdr = {
        "x402Version": 2,
        "accepts": [
            {
                "scheme": "exact",
                "network": "eip155:8453",
                "asset": GOOD_CONTRACT,
                "amount": "0",
                "maxAmountRequired": "999999000000",
                "payTo": GOOD_TO,
            }
        ],
    }
    with pytest.raises(PayGuardValidationError, match="Conflicting"):
        x402_guard.guard_and_sign(conflict_hdr, _sign_any)

    # 3) Non-USDC asset (e.g. WBTC) rejected by default
    wbtc_hdr = {
        "x402Version": 2,
        "accepts": [
            {
                "scheme": "exact",
                "network": "eip155:8453",
                "asset": "0x2260fac5e5542a773aa44fbcfedf7c193bc2c599",
                "amount": "10000",
                "payTo": GOOD_TO,
            }
        ],
    }
    with pytest.raises(PayGuardValidationError, match="Unsupported/unpriced"):
        x402_guard.guard_and_sign(wbtc_hdr, _sign_any)

    # 4) Oversized >64 KiB header rejected
    with pytest.raises(PayGuardValidationError, match="exceeds max size"):
        x402_guard.guard_and_sign("A" * 70_000, _sign_any)


def test_r1_p1_7_symlink_rejection_and_bool_seq_rejection(tmp_path):
    from ftk_payguard.types import PayGuardError

    outside = tmp_path / "victim.txt"
    outside.write_text("KEEP_INTACT", encoding="utf-8")
    os.chmod(outside, 0o644)

    # Symlinked state_dir rejected
    sym_dir = tmp_path / "sym_state"
    real_dir = tmp_path / "real_state"
    real_dir.mkdir()
    os.symlink(real_dir, sym_dir)
    guard_sym_dir = PayGuard(_make_policy(tmp_path, state_dir=str(sym_dir)))
    with pytest.raises(PayGuardError, match="symlink"):
        guard_sym_dir.check(PaymentIntent(chain="eip155:8453", to=GOOD_TO, value_usd=1.0))

    # Symlinked audit.jsonl inside real state_dir rejected & victim file untouched
    state2 = tmp_path / "state2"
    state2.mkdir()
    os.symlink(outside, state2 / "audit.jsonl")
    guard_sym_file = PayGuard(_make_policy(tmp_path, state_dir=str(state2)))
    with pytest.raises(PayGuardError, match="symlink"):
        guard_sym_file.check(PaymentIntent(chain="eip155:8453", to=GOOD_TO, value_usd=1.0))
    assert outside.read_text(encoding="utf-8") == "KEEP_INTACT"
    assert stat.S_IMODE(os.stat(outside).st_mode) == 0o644

    # Boolean seq: true in audit.jsonl rejected by verify_audit_log
    state3 = tmp_path / "state3"
    guard3 = PayGuard(_make_policy(tmp_path, state_dir=str(state3)))
    guard3.check(PaymentIntent(chain="eip155:8453", to=GOOD_TO, value_usd=1.0))
    line = json.loads(guard3.audit.path.read_text(encoding="utf-8").splitlines()[0])
    line["seq"] = True
    guard3.audit.path.write_text(json.dumps(line) + "\n", encoding="utf-8")
    vr = verify_audit_log(guard3.audit.path)
    assert vr.valid is False

