"""MCP tool surface for FTK Agent PayGuard (`payguard_check_payment`, `payguard_policy_summary`)."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from ftk_payguard.guard import PayGuard
from ftk_payguard.types import PaymentIntent

MCP_TOOL_SPECS: list[dict[str, Any]] = [
    {
        "name": "payguard_check_payment",
        "description": (
            "Evaluate a crypto or x402 payment intent against the fail-closed FTK Agent PayGuard "
            "policy (per-tx cap, 24h rolling cap, chain/address allowlists/denylists, unlimited "
            "ERC-20/Permit2 approval blocking, optional remote Pre-Flight Risk API, and SHA-256 "
            "audit logging) BEFORE signing or broadcasting."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["chain", "to", "value_usd"],
            "properties": {
                "chain": {"type": "string", "description": "CAIP-2 chain ID, e.g. eip155:8453"},
                "to": {"type": "string", "description": "Recipient or contract address"},
                "value_usd": {"type": "number", "description": "Estimated USD value (>= 0)"},
                "token": {"type": ["string", "null"], "description": "Optional token contract address"},
                "calldata": {"type": ["string", "null"], "description": "Optional 0x hex calldata"},
                "spender": {"type": ["string", "null"], "description": "Optional approval spender address"},
                "x402_resource": {"type": ["string", "null"], "description": "Optional x402 resource URL"},
                "record_spend": {
                    "type": "boolean",
                    "default": False,
                    "description": "If true and allowed, atomically reserve value_usd in the 24h ledger.",
                },
            },
        },
    },
    {
        "name": "payguard_policy_summary",
        "description": (
            "Inspect the active FTK Agent PayGuard policy bounds, rolling 24h spend utilization, "
            "and tamper-evident SHA-256 audit log verification status."
        ),
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def payguard_check_payment(
    guard: PayGuard,
    *,
    chain: str,
    to: str,
    value_usd: float,
    token: str | None = None,
    calldata: str | None = None,
    spender: str | None = None,
    x402_resource: str | None = None,
    record_spend: bool = False,
) -> dict[str, Any]:
    """MCP tool implementation: evaluate a payment intent and return a JSON-serializable decision."""
    intent = PaymentIntent(
        chain=chain,
        to=to,
        value_usd=value_usd,
        token=token,
        calldata=calldata,
        spender=spender,
        x402_resource=x402_resource,
    )
    return guard.check(intent, record_spend=record_spend).to_dict()


def payguard_policy_summary(guard: PayGuard) -> dict[str, Any]:
    """MCP tool implementation: return sanitized policy bounds, 24h spend, and audit log status."""
    return guard.status()


def register_mcp_tools(mcp_server: Any, guard: PayGuard) -> Any:
    """Mount `payguard_check_payment` and `payguard_policy_summary` onto a FastMCP server instance."""

    @mcp_server.tool(name="payguard_check_payment")
    def _check_payment(
        chain: str,
        to: str,
        value_usd: float,
        token: str | None = None,
        calldata: str | None = None,
        spender: str | None = None,
        x402_resource: str | None = None,
        record_spend: bool = False,
    ) -> dict[str, Any]:
        """Evaluate a crypto or x402 payment intent against the fail-closed PayGuard policy before signing."""
        return payguard_check_payment(
            guard,
            chain=chain,
            to=to,
            value_usd=value_usd,
            token=token,
            calldata=calldata,
            spender=spender,
            x402_resource=x402_resource,
            record_spend=record_spend,
        )

    @mcp_server.tool(name="payguard_policy_summary")
    def _policy_summary() -> dict[str, Any]:
        """Return active PayGuard policy bounds, rolling 24h spend, and audit log verification status."""
        return payguard_policy_summary(guard)

    return mcp_server


def create_mcp_server(policy_path: str | Path, *, name: str = "ftk-payguard") -> Any:
    """Create a standalone FastMCP server with PayGuard tools mounted (requires `mcp` extra)."""
    from mcp.server.fastmcp import FastMCP  # type: ignore[import-not-found]

    guard = PayGuard.from_toml(policy_path)
    server = FastMCP(name)
    return register_mcp_tools(server, guard)
