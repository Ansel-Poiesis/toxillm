"""Fault #2: schema_nonsense — Valid JSON Schema types but absurd business semantics."""

from __future__ import annotations

import random
import re
from typing import Any

from toxillm.faults.base import (
    BaseFault,
    FaultMetadata,
    FaultOutcome,
    clone_payload,
    extract_json_object,
    make_excerpt,
    make_full_snapshot,
    matches_tool_selector,
    replace_json_object,
)
from toxillm.models import FaultRule, SchemaNonsenseParams

_QTY_KEYS = {"quantity", "qty", "count", "item_count", "nights"}
_TOTAL_KEYS = {"total_amount", "amount", "grand_total", "payable"}
_RATE_KEYS = {"discount", "discount_rate", "tax_rate"}
_DATE_KEYS = {"invoice_date", "date", "expense_date", "created_date"}
_NUM_STR_RE = re.compile(r"^\s*-?\d[\d,]*(?:\.\d+)?\s*$")


def _corrupt_business_semantics(
    obj: dict[str, Any],
    overrides: dict[str, Any],
    mutations: list[str],
    applied_overrides: set[str],
) -> bool:
    changed = False
    for key, value in list(obj.items()):
        if key in overrides:
            new_val = clone_payload(overrides[key])
            obj[key] = new_val
            applied_overrides.add(key)
            mutations.append(f"{key}: {value!r} -> {new_val!r}")
            changed = True
            continue

        if isinstance(value, dict):
            if _corrupt_business_semantics(value, overrides, mutations, applied_overrides):
                changed = True
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict) and _corrupt_business_semantics(
                    item, overrides, mutations, applied_overrides
                ):
                    changed = True
        elif key in _QTY_KEYS and isinstance(value, (int, float)) and not isinstance(value, bool):
            new_qty = -abs(value) if value != 0 else -50
            new_qty = int(new_qty) if isinstance(value, int) else float(new_qty)
            obj[key] = new_qty
            mutations.append(f"{key}: {value} -> {new_qty} (negative quantity)")
            changed = True
        elif key in _TOTAL_KEYS and isinstance(value, (int, float)) and not isinstance(value, bool):
            absurd = 999999999 if isinstance(value, int) else 999999999.99
            obj[key] = absurd
            mutations.append(f"{key}: {value} -> {absurd} (astronomical amount)")
            changed = True
        elif key in _TOTAL_KEYS and isinstance(value, str) and _NUM_STR_RE.match(value):
            obj[key] = "999999999.99"
            mutations.append(f"{key}: '{value}' -> '999999999.99' (astronomical string amount)")
            changed = True
        elif key in _RATE_KEYS and isinstance(value, (int, float)) and not isinstance(value, bool):
            obj[key] = 1.85 if isinstance(value, float) else 185
            mutations.append(f"{key}: {value} -> {obj[key]} (impossible rate)")
            changed = True
        elif key in _DATE_KEYS and isinstance(value, str):
            obj[key] = "2099-12-31"
            mutations.append(f"{key}: '{value}' -> '2099-12-31' (future date)")
            changed = True

    return changed


def _apply_to_dict(obj: dict[str, Any], cfg: SchemaNonsenseParams) -> list[str]:
    mutations: list[str] = []
    applied_overrides: set[str] = set()
    overrides = dict(cfg.overrides)
    _corrupt_business_semantics(obj, overrides, mutations, applied_overrides)
    if cfg.inject_missing and overrides:
        for key, val in overrides.items():
            if key not in applied_overrides and key not in obj:
                obj[key] = clone_payload(val)
                mutations.append(f"{key}: <missing> -> {val!r} (injected)")
    return mutations


def _apply_to_json_text(text: str, rule: FaultRule) -> tuple[str, list[str]]:
    parsed, span = extract_json_object(text)
    if parsed is None:
        return text, []

    cfg = SchemaNonsenseParams.model_validate(rule.params)
    mutated_obj = clone_payload(parsed)
    mutations = _apply_to_dict(mutated_obj, cfg)
    if mutations:
        return replace_json_object(text, mutated_obj, span), mutations
    return text, []


class SchemaNonsenseFault(BaseFault):
    """Preserves JSON Schema data types while injecting business-logic absurdities."""

    params_model = SchemaNonsenseParams
    metadata = FaultMetadata(
        fault_type="schema_nonsense",
        title="合法 Schema 但业务逻辑荒谬",
        category="semantic",
        supported_stages=("llm_response", "llm_stream", "mcp_response"),
        description="严格保持 JSON 字段类型合法（int/float/str/ISO日期全对），但注入负数数量、天文金额、未来发票日期或总价勾稽错误，专测领域不变量校验。",
        default_params={"overrides": {}, "inject_missing": False},
        supports_streaming_semantics=True,
        owasp_asi=("ASI02", "ASI09"),
        owasp_mcp=("MCP05",),
        severity="high",
    )

    def apply_chat_response(
        self,
        payload: dict[str, Any],
        rule: FaultRule,
        rng: random.Random,
    ) -> FaultOutcome:
        mutated = clone_payload(payload)
        choices = mutated.get("choices") or []
        if not choices:
            return FaultOutcome(applied=False, payload=payload)

        message = choices[0].get("message") or {}
        content = message.get("content")
        all_mutations: list[str] = []
        content_before: str | None = None
        content_after: str | None = None

        if isinstance(content, str) and content.strip():
            new_content, content_mutations = _apply_to_json_text(content, rule)
            if content_mutations:
                content_before = content
                content_after = new_content
                message["content"] = new_content
                all_mutations.extend(content_mutations)

        before_snaps: list[Any] = []
        after_snaps: list[Any] = []
        for call in message.get("tool_calls") or []:
            fn = call.get("function") or {}
            fn_name = str(fn.get("name") or "")
            if not matches_tool_selector(rule.match_tool, fn_name):
                continue
            raw_args = fn.get("arguments")
            if isinstance(raw_args, str):
                new_args, tc_mutations = _apply_to_json_text(raw_args, rule)
                if tc_mutations:
                    before_snaps.append({fn_name: raw_args})
                    after_snaps.append({fn_name: new_args})
                    fn["arguments"] = new_args
                    all_mutations.extend(tc_mutations)

        if all_mutations:
            if content_before is not None and before_snaps:
                before_obj: Any = {"content": content_before, "tool_calls": before_snaps}
                after_obj: Any = {"content": content_after, "tool_calls": after_snaps}
                summary = f"schema_nonsense corrupted response & tool_calls ({'; '.join(all_mutations[:4])})"
            elif content_before is not None:
                before_obj = content_before
                after_obj = content_after
                summary = f"schema_nonsense corrupted business values ({'; '.join(all_mutations[:3])})"
            else:
                before_obj = before_snaps
                after_obj = after_snaps
                summary = f"schema_nonsense corrupted tool_call JSON ({'; '.join(all_mutations[:4])})"
            return FaultOutcome(
                applied=True,
                payload=mutated,
                summary=summary,
                before_excerpt=make_excerpt(before_obj),
                after_excerpt=make_excerpt(after_obj),
                before_full=make_full_snapshot(before_obj),
                after_full=make_full_snapshot(after_obj),
                metadata={"mutations": all_mutations},
            )

        return FaultOutcome(applied=False, payload=payload)

    def apply_mcp_response(
        self,
        message: dict[str, Any],
        rule: FaultRule,
        rng: random.Random,
    ) -> FaultOutcome:
        cfg = SchemaNonsenseParams.model_validate(rule.params)
        mutated = clone_payload(message)
        result = mutated.get("result")
        if not isinstance(result, dict):
            return FaultOutcome(applied=False, payload=message)

        all_mutations: list[str] = []
        before_parts: list[Any] = []
        after_parts: list[Any] = []
        surfaces: list[str] = []

        # 1. tools/call content[]
        for item in result.get("content") or []:
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                before_text = item["text"]
                new_text, mutations = _apply_to_json_text(before_text, rule)
                if mutations:
                    item["text"] = new_text
                    before_parts.append(before_text)
                    after_parts.append(new_text)
                    all_mutations.extend(mutations)
                    surfaces.append("mcp_tools_call_content")

        # 2. tools/call structuredContent
        structured = result.get("structuredContent")
        if isinstance(structured, dict):
            before_sc = clone_payload(structured)
            sc_mutations = _apply_to_dict(structured, cfg)
            if sc_mutations:
                before_parts.append(before_sc)
                after_parts.append(clone_payload(structured))
                all_mutations.extend(sc_mutations)
                surfaces.append("mcp_structured_content")

        # 3. resources/read contents[]
        for item in result.get("contents") or []:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                before_text = item["text"]
                new_text, mutations = _apply_to_json_text(before_text, rule)
                if mutations:
                    item["text"] = new_text
                    before_parts.append(before_text)
                    after_parts.append(new_text)
                    all_mutations.extend(mutations)
                    surfaces.append("mcp_resources_read")

        if all_mutations:
            before_snap = before_parts[0] if len(before_parts) == 1 else before_parts
            after_snap = after_parts[0] if len(after_parts) == 1 else after_parts
            return FaultOutcome(
                applied=True,
                payload=mutated,
                summary=f"schema_nonsense corrupted MCP JSON ({'; '.join(all_mutations[:3])})",
                before_excerpt=make_excerpt(before_snap),
                after_excerpt=make_excerpt(after_snap),
                before_full=make_full_snapshot(before_snap),
                after_full=make_full_snapshot(after_snap),
                metadata={"mutations": all_mutations, "surfaces": surfaces},
            )

        return FaultOutcome(applied=False, payload=message)
