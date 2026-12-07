"""FTK Agent PayGuard — Fail-closed open-source policy guardrail for AI agent crypto & x402 payments."""
from __future__ import annotations

from ftk_payguard.audit import AuditLog, AuditVerificationResult, verify_audit_log
from ftk_payguard.calldata import CalldataAnalysis, analyze_calldata
from ftk_payguard.guard import (
    DEFAULT_USD_STABLECOIN_ASSETS,
    PayGuard,
    X402PreSignGuard,
    parse_x402_offers,
    parse_x402_payment_required,
)
from ftk_payguard.ledger import SpendLedger
from ftk_payguard.mcp_tools import (
    MCP_TOOL_SPECS,
    create_mcp_server,
    payguard_check_payment,
    payguard_policy_summary,
    register_mcp_tools,
)
from ftk_payguard.policy import PayGuardPolicy
from ftk_payguard.preflight_client import PreflightClient, PreflightError
from ftk_payguard.types import (
    PayGuardBlockedError,
    PayGuardError,
    PayGuardValidationError,
    PaymentIntent,
    PolicyConfigError,
    PolicyDecision,
)

__version__ = "0.1.0"

__all__ = [
    "AuditLog",
    "AuditVerificationResult",
    "CalldataAnalysis",
    "DEFAULT_USD_STABLECOIN_ASSETS",
    "MCP_TOOL_SPECS",
    "PayGuard",
    "PayGuardBlockedError",
    "PayGuardError",
    "PayGuardPolicy",
    "PayGuardValidationError",
    "PaymentIntent",
    "PolicyConfigError",
    "PolicyDecision",
    "PreflightClient",
    "PreflightError",
    "SpendLedger",
    "X402PreSignGuard",
    "__version__",
    "analyze_calldata",
    "create_mcp_server",
    "parse_x402_offers",
    "parse_x402_payment_required",
    "payguard_check_payment",
    "payguard_policy_summary",
    "register_mcp_tools",
    "verify_audit_log",
]
