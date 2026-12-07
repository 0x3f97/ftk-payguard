# FTK Agent PayGuard

**Fail-closed open-source policy guardrail for AI agents making crypto and x402 payments.**

MIT licensed. Zero private keys stored, zero custodial custody, zero silent bypasses.

```
┌───────────────────────────┐
│   AI Agent / MCP Client   │
│  (x402 / EVM / Solana)    │
└─────────────┬─────────────┘
              │ PaymentIntent (pre-sign)
              ▼
┌──────────────────────────────────────────────────────────┐
│                 FTK Agent PayGuard (Local)               │
│  1. Strict Schema Validation (reject NaN/Inf/bool/bad)   │
│  2. CAIP-2 Chain + Allowlist / Denylist (deny wins)      │
│  3. Static Calldata & Unlimited Approval Blocker         │
│     (approve / increaseAllowance / permit / Permit2 /    │
│      setApprovalForAll / transferOwnership / upgradeTo)  │
│  4. Per-Tx Cap + Atomic Rolling 24h Spend Ledger (flock) │
│  5. Optional Remote Pre-Flight Risk Gate (x402 $0.02)    │
│  6. Tamper-Evident SHA-256 Hash-Chained Audit Log (0600) │
└─────────────┬──────────────────────────┬─────────────────┘
              │ ALLOW                    │ BLOCK
              ▼                          ▼
   Sign EIP-3009 / Broadcast     Abort before signing
```

## Why PayGuard

Autonomous agents paying via **x402** (`transferWithAuthorization`) or executing EVM/Solana transactions need deterministic, fail-closed spending and approval guardrails *before* a key ever signs:

- **Closes unlimited-allowance drain risk**: Decodes `approve`, `increaseAllowance`, EIP-2612 `permit`, Permit2, and `setApprovalForAll(true)` and blocks grants `>= 2^255` (or Permit2 `>= 2^159`) by default.
- **Deterministic spend bounds**: Enforces `max_tx_usd` and a rolling 24-hour `max_daily_usd` with POSIX `flock` locking and atomic `fsync` + `os.replace` writes (`0600` permissions).
- **Tamper-evident auditability**: Every `ALLOW`, `WARN`, and `BLOCK` decision is appended to a SHA-256 hash-chained JSONL log (`verify-log` detects any modification or truncation). Zero secrets or signatures are ever logged.
- **Optional Remote Pre-Flight Risk API**: Pair local policy bounds with `https://api.ftkai.io/v1/payguard/preflight` ($0.02 USDC on Base via x402) for read-only on-chain bytecode analysis (`SELFDESTRUCT`, `DELEGATECALL`, `CREATE2`, EIP-1167/1967 proxy detection, EOA vs contract mismatch).

## Quickstart

### 1. Initialize a Policy

```bash
pip install -e .
ftk-payguard init --output policy.toml
```

See [examples/policy.example.toml](examples/policy.example.toml) for a fully commented policy file.

### 2. Evaluate a Payment from the CLI

```bash
ftk-payguard check \
  --policy policy.toml \
  --chain eip155:8453 \
  --to 0xa89198990F10fAF56Ec9585c16dFd931973bFbd7 \
  --value-usd 0.02 \
  --record

ftk-payguard status --policy policy.toml
ftk-payguard verify-log --policy policy.toml
```

Exit codes: `0` = allowed (`ALLOW` / `WARN`), `2` = blocked (`BLOCK`) or tampered log, `1` = invalid policy/CLI input.

### 3. Python SDK & x402 Pre-Sign Guard

```python
from ftk_payguard import PayGuard, PaymentIntent, X402PreSignGuard

guard = PayGuard.from_toml("policy.toml")

decision = guard.authorize_and_record(
    PaymentIntent(
        chain="eip155:8453",
        to="0xa89198990F10fAF56Ec9585c16dFd931973bFbd7",
        value_usd=0.02,
        x402_resource="https://api.ftkai.io/v1/payguard/preflight",
    )
)

# Guard an x402 PAYMENT-REQUIRED header BEFORE signing EIP-3009:
x402_guard = X402PreSignGuard(guard)
decision, signature = x402_guard.guard_and_sign(
    payment_required_header,
    sign_fn=lambda: my_wallet_sign_eip3009(),
)
```

### 4. Mount into Any MCP Agent in 1 Minute

```python
from ftk_payguard import PayGuard, register_mcp_tools
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("my-agent")
guard = PayGuard.from_toml("policy.toml")
register_mcp_tools(mcp, guard)
# Exposes: payguard_check_payment, payguard_policy_summary
```

## Security Properties

- **Fail-Closed Validation**: Rejects `bool` passed as numbers, `NaN`, `Inf`, negative bounds, unknown TOML keys (typo protection), malformed addresses/calldata, and corrupted ledger/audit files.
- **Denylist Precedence**: `denied_recipients` and `denied_contracts` always override `allowed_recipients` and `allowed_contracts`.
- **Zero SSRF**: Remote preflight URL is strictly validated (HTTPS only, no embedded credentials, no private/loopback/link-local targets).

## License

MIT — see [LICENSE](LICENSE).
