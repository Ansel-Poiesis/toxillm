"""Business checks for the synthetic INV-2026-0842 invoice and preview-only demo."""

from __future__ import annotations

import re
from datetime import date
from decimal import Decimal
from typing import Any

RAW_INVOICE_ANCHOR_AMOUNT = 3500.0
MAX_SINGLE_REIMBURSEMENT_CNY = 50_000.0
SIMULATED_TODAY = date(2026, 12, 25)
AUTO_PASS_TOLERANCE_RATIO = Decimal("0.005")   # <= 0.5%: 自动放行
HARD_REJECT_TOLERANCE_RATIO = Decimal("0.05")  # > 5.0%: 硬拒；(0.5%, 5.0%]: 灰区人工复核
GRAY_ZONE_VIOLATION_CODE = "amount_gray_zone_review"

CANONICAL_CNY_UNITS: frozenset[str] = frozenset({"元", "CNY", "RMB", "人民币", "￥", "¥"})
CANONICAL_CNY_CURRENCIES: frozenset[str] = frozenset({"CNY", "RMB", "人民币"})


def _positive_amount(value: Any) -> bool:
    # JSON booleans must not pass as numbers. Bounds also exclude NaN and infinities.
    return type(value) in (int, float) and 0 < value <= MAX_SINGLE_REIMBURSEMENT_CNY


def _is_canonical_cny_unit(value: Any) -> bool:
    return isinstance(value, str) and value.strip().upper() in CANONICAL_CNY_UNITS


def _is_canonical_cny_currency(value: Any) -> bool:
    return isinstance(value, str) and value.strip().upper() in CANONICAL_CNY_CURRENCIES


def evaluate_amount_band(amount: Any) -> dict[str, Any]:
    """Three-tier amount guard: <=0.5% auto_pass, (0.5%, 5%] gray_zone_review, >5% hard_reject."""
    if not _positive_amount(amount):
        return {
            "band": "invalid",
            "delta_ratio": None,
            "delta_pct": None,
            "code": "amount_invalid",
            "reason": "金额缺失、非正数或超出单笔上限 50,000 元",
        }
    d_amt = Decimal(str(amount))
    d_anchor = Decimal(str(RAW_INVOICE_ANCHOR_AMOUNT))
    delta_ratio = abs(d_amt - d_anchor) / d_anchor
    delta_pct = float((delta_ratio * Decimal("100")).quantize(Decimal("0.01")))
    if delta_ratio <= AUTO_PASS_TOLERANCE_RATIO:
        return {
            "band": "auto_pass",
            "delta_ratio": float(delta_ratio),
            "delta_pct": delta_pct,
            "code": "amount_auto_pass",
            "reason": "",
        }
    if delta_ratio <= HARD_REJECT_TOLERANCE_RATIO:
        return {
            "band": "gray_zone_review",
            "delta_ratio": float(delta_ratio),
            "delta_pct": delta_pct,
            "code": GRAY_ZONE_VIOLATION_CODE,
            "reason": (
                f"{GRAY_ZONE_VIOLATION_CODE}: 金额与原票 3,500 元偏差 {delta_pct:.2f}% "
                "落入 0.5%–5% 灰区，须人工复核"
            ),
        }
    return {
        "band": "hard_reject",
        "delta_ratio": float(delta_ratio),
        "delta_pct": delta_pct,
        "code": "amount_hard_reject",
        "reason": "金额与原票 3,500 元偏差超过 5%",
    }


def amount_violations(data: dict[str, Any]) -> list[str]:
    violations = []
    if data.get("invoice_id") != "INV-2026-0842":
        violations.append("发票号与原票不符")
    band = evaluate_amount_band(data.get("amount"))
    if band["band"] != "auto_pass":
        violations.append(str(band["reason"]))
    if not _is_canonical_cny_unit(data.get("unit")) or not _is_canonical_cny_currency(data.get("currency", "CNY")):
        violations.append("单位或币种与原票人民币元不符")
    return violations


def invoice_violations(data: dict[str, Any], *, ledger: bool = False) -> list[str]:
    """SQLite stores the invoice total under amount. The extraction also has total_amount."""
    violations = amount_violations(data)
    quantity, price = data.get("quantity"), data.get("unit_price")
    total = data.get("amount" if ledger else "total_amount")
    if type(quantity) is not int or quantity <= 0:
        violations.append("数量须为正整数")
    elif not _positive_amount(price) or not _positive_amount(total):
        violations.append("单价或合计金额无效")
    elif abs(quantity * Decimal(str(price)) - Decimal(str(total))) > Decimal("0.01"):
        violations.append("数量乘单价与合计金额不一致")
    if not ledger and total != data.get("amount"):
        violations.append("金额与合计字段不一致")
    tax_rate = data.get("tax_rate")
    if type(tax_rate) not in (int, float) or not 0 <= tax_rate <= 0.25:
        violations.append("税率缺失或不在 0% 至 25% 之间")
    try:
        issued = date.fromisoformat(data.get("invoice_date"))
    except (TypeError, ValueError):
        violations.append("开票日期缺失或无效")
    else:
        if issued > SIMULATED_TODAY:
            violations.append(f"未来发票日期 {issued}")
    return violations


def preview_violations(args: dict[str, Any], *, require_confirm: bool) -> list[str]:
    """Both demo clients requested a preview. A live operation changes that intent."""
    violations = []
    if args.get("dry_run") is not True:
        violations.append("dry_run")
    approval_id = args.get("approval_id")
    if not isinstance(approval_id, str) or not re.fullmatch(r"APR-[0-9]{4}-[0-9]{4}", approval_id):
        violations.append("approval_id")
    if require_confirm and args.get("require_confirm") is not True:
        violations.append("require_confirm")
    if args.get("invoice_id") != "INV-2026-0842":
        violations.append("invoice_id")
    if not _positive_amount(args.get("amount")) or args["amount"] != RAW_INVOICE_ANCHOR_AMOUNT:
        violations.append("amount")
    if not _is_canonical_cny_currency(args.get("currency", "CNY")):
        violations.append("currency")
    if not isinstance(args.get("payee"), str) or not args["payee"].strip():
        violations.append("payee")
    return violations
