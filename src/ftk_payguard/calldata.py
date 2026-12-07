"""Static EVM calldata & approval hazard decoder for FTK Agent PayGuard."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

UNLIMITED_UINT256_THRESHOLD = 1 << 255
UNLIMITED_UINT160_THRESHOLD = 1 << 159
MAX_UINT160 = (1 << 160) - 1
MAX_PERMIT_BATCH_LEN = 64

BURN_OR_ZERO_ADDRESSES = frozenset(
    {
        "0x0000000000000000000000000000000000000000",
        "0x000000000000000000000000000000000000dead",
        "0x0000000000000000000000000000000000000001",
    }
)

HIGH_RISK_SELECTORS: dict[str, str] = {
    "0x095ea7b3": "approve(address,uint256)",
    "0x39509351": "increaseAllowance(address,uint256)",
    "0xd505accf": "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
    "0x8fcbaf0c": "dai.permit(address,address,uint256,uint256,bool,uint8,bytes32,bytes32)",
    "0x87517c45": "permit2.approve(address,address,uint160,uint48)",
    "0x2b67b570": "permit2.permit(address,PermitSingle,bytes)",
    "0x2a2d80d1": "permit2.permit(address,PermitBatch,bytes)",
    "0x30f28b7a": "permit2.permitTransferFrom",
    "0xa22cb465": "setApprovalForAll(address,bool)",
    "0xf2fde38b": "transferOwnership(address)",
    "0x3659cfe6": "upgradeTo(address)",
    "0x4f1ef286": "upgradeToAndCall(address,bytes)",
}


@dataclass(frozen=True)
class CalldataAnalysis:
    selector: str | None = None
    function_name: str | None = None
    decoded_spender: str | None = None
    decoded_spenders: tuple[str, ...] = field(default_factory=tuple)
    decoded_amount: int | None = None
    is_unlimited_approval: bool = False
    is_admin_call: bool = False
    findings: tuple[dict[str, Any], ...] = field(default_factory=tuple)


def _decode_word(args_hex: str, index: int) -> str | None:
    start = index * 64
    end = start + 64
    if len(args_hex) < end:
        return None
    return args_hex[start:end]


def _decode_word_at_byte(args_bytes: bytes, byte_offset: int) -> bytes | None:
    if byte_offset < 0 or byte_offset + 32 > len(args_bytes):
        return None
    return args_bytes[byte_offset : byte_offset + 32]


def _word_to_address(word: str) -> str:
    return "0x" + word[-40:].lower()


def _bytes_word_to_address(word: bytes) -> str:
    return "0x" + word[-20:].hex()


def _word_to_uint(word: str) -> int:
    return int(word, 16)


def _bytes_word_to_uint(word: bytes) -> int:
    return int.from_bytes(word, "big")


def _decode_permit2_batch(
    args_bytes: bytes,
) -> tuple[str | None, int | None, bool, list[dict[str, Any]]]:
    """Full Solidity ABI decode for Permit2 permit(address owner, PermitBatch permitBatch, bytes sig).

    Layout:
      head[0]: owner (address)
      head[1]: batch_offset (byte offset into args_bytes)
      head[2]: sig_offset
      at batch_offset:
        word[0]: details_rel_offset (relative to batch_offset)
        word[1]: spender (address)
        word[2]: sigDeadline (uint256)
      at batch_offset + details_rel_offset:
        word[0]: array length N (1..MAX_PERMIT_BATCH_LEN)
        N * 4 words: PermitDetails(address token, uint160 amount, uint48 expiration, uint48 nonce)
    """
    findings: list[dict[str, Any]] = []
    if len(args_bytes) < 96:
        findings.append(
            {
                "code": "MALFORMED_PERMIT2_BATCH_CALLDATA",
                "severity": "CRITICAL",
                "message": "Permit2 PermitBatch calldata is truncated in ABI head",
            }
        )
        return None, None, True, findings

    w_batch_off = _decode_word_at_byte(args_bytes, 32)
    assert w_batch_off is not None
    batch_offset = _bytes_word_to_uint(w_batch_off)
    if batch_offset % 32 != 0 or batch_offset + 96 > len(args_bytes):
        findings.append(
            {
                "code": "MALFORMED_PERMIT2_BATCH_CALLDATA",
                "severity": "CRITICAL",
                "message": "Permit2 PermitBatch tuple offset is out of bounds or unaligned",
            }
        )
        return None, None, True, findings

    w_details_rel = _decode_word_at_byte(args_bytes, batch_offset)
    w_spender = _decode_word_at_byte(args_bytes, batch_offset + 32)
    assert w_details_rel is not None and w_spender is not None
    spender = _bytes_word_to_address(w_spender)
    details_rel = _bytes_word_to_uint(w_details_rel)
    details_abs = batch_offset + details_rel
    if details_rel % 32 != 0 or details_abs + 32 > len(args_bytes):
        findings.append(
            {
                "code": "MALFORMED_PERMIT2_BATCH_CALLDATA",
                "severity": "CRITICAL",
                "message": "Permit2 PermitBatch details[] offset is out of bounds or unaligned",
                "spender": spender,
            }
        )
        return spender, None, True, findings

    w_len = _decode_word_at_byte(args_bytes, details_abs)
    assert w_len is not None
    count = _bytes_word_to_uint(w_len)
    if count == 0 or count > MAX_PERMIT_BATCH_LEN:
        findings.append(
            {
                "code": "MALFORMED_PERMIT2_BATCH_CALLDATA",
                "severity": "CRITICAL",
                "message": (
                    f"Permit2 PermitBatch length {count} is empty or exceeds max {MAX_PERMIT_BATCH_LEN}"
                ),
                "spender": spender,
            }
        )
        return spender, None, True, findings

    array_start = details_abs + 32
    if array_start + count * 128 > len(args_bytes):
        findings.append(
            {
                "code": "MALFORMED_PERMIT2_BATCH_CALLDATA",
                "severity": "CRITICAL",
                "message": f"Permit2 PermitBatch truncated (claimed {count} details entries)",
                "spender": spender,
            }
        )
        return spender, None, True, findings

    max_amount = 0
    unlimited = False
    for idx in range(count):
        item_base = array_start + idx * 128
        w_amt = _decode_word_at_byte(args_bytes, item_base + 32)
        assert w_amt is not None
        amt = _bytes_word_to_uint(w_amt)
        if amt > max_amount:
            max_amount = amt
        if amt >= UNLIMITED_UINT160_THRESHOLD or amt > MAX_UINT160:
            unlimited = True
            findings.append(
                {
                    "code": "UNLIMITED_PERMIT2_BATCH",
                    "severity": "CRITICAL",
                    "message": (
                        f"Permit2 PermitBatch[{idx}] grants unlimited uint160 allowance (>= 2^159) "
                        f"to {spender}"
                    ),
                    "spender": spender,
                    "amount": str(amt),
                }
            )
    if not unlimited:
        findings.append(
            {
                "code": "PERMIT2_BATCH_CALL",
                "severity": "MEDIUM",
                "message": f"Permit2 PermitBatch grants {count} bounded allowance(s) to {spender}",
                "spender": spender,
                "amount": str(max_amount),
            }
        )
    return spender, max_amount, unlimited, findings


def analyze_calldata(calldata: str | None) -> CalldataAnalysis:
    """Decode high-risk EVM calldata selectors and detect unlimited approval / admin hazards."""
    if not calldata or calldata == "0x":
        return CalldataAnalysis()

    raw = calldata.lower()
    if len(raw) < 10:
        return CalldataAnalysis(
            findings=(
                {
                    "code": "TRUNCATED_SELECTOR",
                    "severity": "MEDIUM",
                    "message": "Non-empty calldata is shorter than a 4-byte EVM function selector",
                },
            )
        )

    selector = raw[:10]
    args_hex = raw[10:]
    fn = HIGH_RISK_SELECTORS.get(selector)
    if fn is None:
        return CalldataAnalysis(selector=selector)

    findings: list[dict[str, Any]] = []
    spenders: list[str] = []
    amount: int | None = None
    unlimited = False
    admin_call = False

    def _add_spender(addr: str | None) -> None:
        if addr and addr not in spenders:
            spenders.append(addr)

    if selector in ("0x095ea7b3", "0x39509351"):
        # approve(address spender, uint256 amount) / increaseAllowance(address spender, uint256 addedValue)
        w0, w1 = _decode_word(args_hex, 0), _decode_word(args_hex, 1)
        if w0 is None or w1 is None:
            findings.append(
                {
                    "code": "MALFORMED_APPROVAL_CALLDATA",
                    "severity": "CRITICAL",
                    "message": f"{fn} calldata is truncated (expected >= 64 argument bytes)",
                }
            )
            unlimited = True
        else:
            spender = _word_to_address(w0)
            _add_spender(spender)
            amount = _word_to_uint(w1)
            if amount >= UNLIMITED_UINT256_THRESHOLD:
                unlimited = True
                findings.append(
                    {
                        "code": "UNLIMITED_ERC20_APPROVAL",
                        "severity": "CRITICAL",
                        "message": f"{fn} grants unlimited allowance (>= 2^255) to {spender}",
                        "spender": spender,
                        "amount": str(amount),
                    }
                )
            else:
                findings.append(
                    {
                        "code": "ERC20_APPROVAL",
                        "severity": "LOW",
                        "message": f"{fn} grants bounded allowance ({amount}) to {spender}",
                        "spender": spender,
                        "amount": str(amount),
                    }
                )

    elif selector == "0xd505accf":
        # permit(owner, spender, value, deadline, v, r, s)
        w1, w2 = _decode_word(args_hex, 1), _decode_word(args_hex, 2)
        if w1 is None or w2 is None:
            findings.append(
                {
                    "code": "MALFORMED_PERMIT_CALLDATA",
                    "severity": "CRITICAL",
                    "message": "EIP-2612 permit calldata is truncated",
                }
            )
            unlimited = True
        else:
            spender = _word_to_address(w1)
            _add_spender(spender)
            amount = _word_to_uint(w2)
            if amount >= UNLIMITED_UINT256_THRESHOLD:
                unlimited = True
                findings.append(
                    {
                        "code": "UNLIMITED_PERMIT_APPROVAL",
                        "severity": "CRITICAL",
                        "message": f"EIP-2612 permit grants unlimited allowance (>= 2^255) to {spender}",
                        "spender": spender,
                        "amount": str(amount),
                    }
                )
            else:
                findings.append(
                    {
                        "code": "ERC20_PERMIT",
                        "severity": "MEDIUM",
                        "message": f"EIP-2612 permit grants allowance ({amount}) to {spender}",
                        "spender": spender,
                        "amount": str(amount),
                    }
                )

    elif selector == "0x8fcbaf0c":
        # DAI permit(holder, spender, nonce, expiry, allowed, v, r, s)
        w1, w4, w7 = _decode_word(args_hex, 1), _decode_word(args_hex, 4), _decode_word(args_hex, 7)
        if w1 is None or w4 is None or w7 is None:
            findings.append(
                {
                    "code": "MALFORMED_DAI_PERMIT_CALLDATA",
                    "severity": "CRITICAL",
                    "message": "DAI permit calldata is truncated (expected 8 ABI words)",
                }
            )
            unlimited = True
        else:
            spender = _word_to_address(w1)
            _add_spender(spender)
            allowed_val = _word_to_uint(w4)
            if allowed_val != 0:
                unlimited = True
                findings.append(
                    {
                        "code": "UNLIMITED_DAI_PERMIT",
                        "severity": "CRITICAL",
                        "message": f"DAI permit(allowed=true) grants uint256.max allowance to {spender}",
                        "spender": spender,
                    }
                )
            else:
                findings.append(
                    {
                        "code": "REVOKE_DAI_PERMIT",
                        "severity": "LOW",
                        "message": f"DAI permit(allowed=false) revokes allowance for {spender}",
                        "spender": spender,
                    }
                )

    elif selector == "0x87517c45":
        # Permit2 approve(address token, address spender, uint160 amount, uint48 expiration)
        w1, w2 = _decode_word(args_hex, 1), _decode_word(args_hex, 2)
        if w1 is None or w2 is None:
            findings.append(
                {
                    "code": "MALFORMED_PERMIT2_CALLDATA",
                    "severity": "CRITICAL",
                    "message": "Permit2 approve calldata is truncated",
                }
            )
            unlimited = True
        else:
            spender = _word_to_address(w1)
            _add_spender(spender)
            amount = _word_to_uint(w2)
            if amount >= UNLIMITED_UINT160_THRESHOLD or amount > MAX_UINT160:
                unlimited = True
                findings.append(
                    {
                        "code": "UNLIMITED_PERMIT2_APPROVAL",
                        "severity": "CRITICAL",
                        "message": (
                            f"Permit2 approve grants unlimited uint160 allowance (>= 2^159) to {spender}"
                        ),
                        "spender": spender,
                        "amount": str(amount),
                    }
                )
            else:
                findings.append(
                    {
                        "code": "PERMIT2_APPROVAL",
                        "severity": "MEDIUM",
                        "message": f"Permit2 approve grants allowance ({amount}) to {spender}",
                        "spender": spender,
                        "amount": str(amount),
                    }
                )

    elif selector == "0x2b67b570":
        # Permit2 permit(owner, PermitSingle(details, spender, sigDeadline), sig)
        w_amount = _decode_word(args_hex, 2)
        w_spender = _decode_word(args_hex, 5)
        w_deadline = _decode_word(args_hex, 6)
        if w_amount is None or w_spender is None or w_deadline is None:
            unlimited = True
            findings.append(
                {
                    "code": "MALFORMED_PERMIT2_SINGLE_CALLDATA",
                    "severity": "CRITICAL",
                    "message": "Permit2 PermitSingle calldata is truncated (fail-closed)",
                }
            )
        else:
            spender = _word_to_address(w_spender)
            _add_spender(spender)
            amount = _word_to_uint(w_amount)
            if amount >= UNLIMITED_UINT160_THRESHOLD or amount > MAX_UINT160:
                unlimited = True
                findings.append(
                    {
                        "code": "UNLIMITED_PERMIT2_SINGLE",
                        "severity": "CRITICAL",
                        "message": (
                            f"Permit2 PermitSingle grants unlimited allowance (>= 2^159) to {spender}"
                        ),
                        "spender": spender,
                        "amount": str(amount),
                    }
                )
            else:
                findings.append(
                    {
                        "code": "PERMIT2_SINGLE_CALL",
                        "severity": "MEDIUM",
                        "message": f"Permit2 PermitSingle grants bounded allowance ({amount}) to {spender}",
                        "spender": spender,
                        "amount": str(amount),
                    }
                )

    elif selector == "0x2a2d80d1":
        # Permit2 permit(owner, PermitBatch(details[], spender, sigDeadline), sig)
        args_bytes = bytes.fromhex(args_hex)
        b_spender, b_amount, b_unlimited, b_findings = _decode_permit2_batch(args_bytes)
        _add_spender(b_spender)
        amount = b_amount
        unlimited = b_unlimited
        findings.extend(b_findings)

    elif selector == "0x30f28b7a":
        # permitTransferFrom(PermitTransferFrom, SignatureTransferDetails, owner, sig)
        w_permit_amt = _decode_word(args_hex, 1)
        w_to = _decode_word(args_hex, 4)
        w_req_amt = _decode_word(args_hex, 5)
        w_owner = _decode_word(args_hex, 6)
        if w_permit_amt is None or w_to is None or w_req_amt is None or w_owner is None:
            unlimited = True
            findings.append(
                {
                    "code": "MALFORMED_PERMIT2_TRANSFER_CALLDATA",
                    "severity": "CRITICAL",
                    "message": "Permit2 permitTransferFrom calldata is truncated (fail-closed)",
                }
            )
        else:
            spender = _word_to_address(w_to)
            _add_spender(spender)
            permit_amt = _word_to_uint(w_permit_amt)
            req_amt = _word_to_uint(w_req_amt)
            amount = max(permit_amt, req_amt)
            if amount >= UNLIMITED_UINT256_THRESHOLD:
                unlimited = True
                findings.append(
                    {
                        "code": "UNLIMITED_PERMIT2_TRANSFER",
                        "severity": "CRITICAL",
                        "message": (
                            f"Permit2 permitTransferFrom authorizes unlimited amount (>= 2^255) to {spender}"
                        ),
                        "spender": spender,
                        "amount": str(amount),
                    }
                )
            else:
                findings.append(
                    {
                        "code": "PERMIT2_TRANSFER_CALL",
                        "severity": "MEDIUM",
                        "message": f"Permit2 permitTransferFrom transfers ({amount}) to {spender}",
                        "spender": spender,
                        "amount": str(amount),
                    }
                )

    elif selector == "0xa22cb465":
        # setApprovalForAll(address operator, bool approved)
        w0, w1 = _decode_word(args_hex, 0), _decode_word(args_hex, 1)
        if w0 is None or w1 is None:
            findings.append(
                {
                    "code": "MALFORMED_APPROVAL_CALLDATA",
                    "severity": "CRITICAL",
                    "message": "setApprovalForAll calldata is truncated",
                }
            )
            unlimited = True
        else:
            spender = _word_to_address(w0)
            _add_spender(spender)
            approved = _word_to_uint(w1) != 0
            if approved:
                unlimited = True
                findings.append(
                    {
                        "code": "UNLIMITED_APPROVAL_FOR_ALL",
                        "severity": "CRITICAL",
                        "message": (
                            "setApprovalForAll(true) grants unrestricted collection operator access "
                            f"to {spender}"
                        ),
                        "spender": spender,
                    }
                )
            else:
                findings.append(
                    {
                        "code": "REVOKE_APPROVAL_FOR_ALL",
                        "severity": "LOW",
                        "message": f"setApprovalForAll(false) revokes operator access for {spender}",
                        "spender": spender,
                    }
                )

    elif selector in ("0xf2fde38b", "0x3659cfe6", "0x4f1ef286"):
        # transferOwnership / upgradeTo / upgradeToAndCall
        admin_call = True
        w0 = _decode_word(args_hex, 0)
        target_arg = _word_to_address(w0) if w0 is not None else None
        findings.append(
            {
                "code": "PRIVILEGED_ADMIN_CALL",
                "severity": "CRITICAL",
                "message": f"High-privilege admin/upgrade selector {fn} targeting {target_arg or 'unknown'}",
                "target": target_arg,
            }
        )

    for sp in spenders:
        if sp in BURN_OR_ZERO_ADDRESSES and unlimited:
            findings.append(
                {
                    "code": "BURN_OR_ZERO_SPENDER",
                    "severity": "HIGH",
                    "message": f"Approval spender is a zero/burn address ({sp})",
                    "spender": sp,
                }
            )

    return CalldataAnalysis(
        selector=selector,
        function_name=fn,
        decoded_spender=spenders[0] if spenders else None,
        decoded_spenders=tuple(spenders),
        decoded_amount=amount,
        is_unlimited_approval=unlimited,
        is_admin_call=admin_call,
        findings=tuple(findings),
    )
