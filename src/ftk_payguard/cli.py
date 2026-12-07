"""Command-line interface for FTK Agent PayGuard (`ftk-payguard`)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ftk_payguard.audit import verify_audit_log
from ftk_payguard.guard import PayGuard
from ftk_payguard.types import PayGuardError, PaymentIntent

DEFAULT_POLICY_TEMPLATE = """# FTK Agent PayGuard — Fail-Closed Policy Configuration
max_tx_usd = 25.0
max_daily_usd = 100.0
allowed_chains = [
    "eip155:8453",
    "eip155:1",
    "eip155:42161",
    "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
]
allowed_recipients = []
denied_recipients = [
    "0x0000000000000000000000000000000000000000",
    "0x000000000000000000000000000000000000dead",
]
allowed_contracts = []
denied_contracts = []
block_unlimited_approval = true
block_admin_calls = true
require_preflight_api = false
preflight_api_url = "https://api.ftkai.io/v1/payguard/preflight"
preflight_timeout_s = 3.0
fail_closed_on_api_error = true
block_on_preflight_warn = false
state_dir = "~/.ftk-payguard"
"""


def _cmd_init(args: argparse.Namespace) -> int:
    out = Path(args.output).expanduser()
    if out.exists() and not args.force:
        print(f"error: {out} already exists (pass --force to overwrite)", file=sys.stderr)
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(DEFAULT_POLICY_TEMPLATE, encoding="utf-8")
    print(f"Initialized PayGuard policy at {out}")
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    try:
        guard = PayGuard.from_toml(args.policy)
    except PayGuardError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    intent = PaymentIntent(
        chain=args.chain,
        to=args.to,
        value_usd=args.value_usd,
        token=args.token,
        calldata=args.calldata,
        spender=args.spender,
        x402_resource=args.x402_resource,
    )
    decision = guard.check(intent, record_spend=args.record)
    if args.json:
        print(json.dumps(decision.to_dict(), indent=2, sort_keys=True))
    else:
        print(f"verdict: {decision.verdict} (allowed={decision.allowed})")
        if decision.reasons:
            for r in decision.reasons:
                print(f"  - {r}")
        print(
            f"24h spend: ${decision.daily_spent_usd:.4f} / remaining ${decision.remaining_daily_usd:.4f}"
        )
        print(f"audit_hash: {decision.audit_entry_hash}")
    return 0 if decision.allowed else 2


def _cmd_verify_log(args: argparse.Namespace) -> int:
    log_path = Path(args.log).expanduser() if args.log else Path("~/.ftk-payguard/audit.jsonl").expanduser()
    if args.policy and not args.log:
        try:
            guard = PayGuard.from_toml(args.policy)
            log_path = guard.audit.path
        except PayGuardError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
    res = verify_audit_log(log_path)
    if args.json:
        print(json.dumps(res.to_dict(), indent=2, sort_keys=True))
    else:
        if res.valid:
            print(f"OK: verified {res.entries} entries (last_hash={res.last_hash})")
        else:
            print(f"TAMPERED: {res.error} (line={res.corrupted_line})", file=sys.stderr)
    return 0 if res.valid else 2


def _cmd_status(args: argparse.Namespace) -> int:
    try:
        guard = PayGuard.from_toml(args.policy)
        st = guard.status()
    except PayGuardError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(st, indent=2, sort_keys=True))
    else:
        pol = st["policy"]
        print(f"max_tx_usd: ${pol['max_tx_usd']:.2f} | max_daily_usd: ${pol['max_daily_usd']:.2f}")
        print(f"allowed_chains: {', '.join(pol['allowed_chains'])}")
        print(
            f"24h spent: ${st['daily_spent_usd']:.4f} | remaining: ${st['remaining_daily_usd']:.4f}"
        )
        audit = st["audit_log"]
        print(
            f"audit_log: {audit['path']} (valid={audit['valid']}, entries={audit['entries']})"
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ftk-payguard",
        description="FTK Agent PayGuard — fail-closed policy guardrail for AI agent crypto & x402 payments.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Create a starter fail-closed policy.toml")
    p_init.add_argument("--output", "-o", default="policy.toml", help="Output path (default: policy.toml)")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing file")
    p_init.set_defaults(func=_cmd_init)

    p_check = sub.add_parser("check", help="Evaluate a payment intent against policy.toml")
    p_check.add_argument("--policy", "-p", default="policy.toml", help="Path to policy.toml")
    p_check.add_argument("--chain", required=True, help="CAIP-2 chain ID (e.g. eip155:8453)")
    p_check.add_argument("--to", required=True, help="Recipient or contract address")
    p_check.add_argument("--value-usd", type=float, required=True, help="Payment value in USD")
    p_check.add_argument("--token", default=None, help="Optional token contract address")
    p_check.add_argument("--calldata", default=None, help="Optional 0x hex calldata")
    p_check.add_argument("--spender", default=None, help="Optional approval spender address")
    p_check.add_argument("--x402-resource", default=None, help="Optional x402 resource URL")
    p_check.add_argument("--record", action="store_true", help="Record spend into 24h ledger if allowed")
    p_check.add_argument("--json", action="store_true", help="Output JSON")
    p_check.set_defaults(func=_cmd_check)

    p_verify = sub.add_parser("verify-log", help="Verify SHA-256 hash chain integrity of audit.jsonl")
    p_verify.add_argument("--log", default=None, help="Path to audit.jsonl")
    p_verify.add_argument(
        "--policy", "-p", default=None, help="Resolve audit.jsonl from policy.toml state_dir"
    )
    p_verify.add_argument("--json", action="store_true", help="Output JSON")
    p_verify.set_defaults(func=_cmd_verify_log)

    p_status = sub.add_parser("status", help="Show active policy bounds, 24h spend, and audit status")
    p_status.add_argument("--policy", "-p", default="policy.toml", help="Path to policy.toml")
    p_status.add_argument("--json", action="store_true", help="Output JSON")
    p_status.set_defaults(func=_cmd_status)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
