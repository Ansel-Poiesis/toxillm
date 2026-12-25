"""Fault #7: polarity_flip — Silent boolean / policy decision polarity reversal."""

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
    replace_json_object,
)
from toxillm.models import FaultRule, PolarityFlipParams

_NEG_TO_POS_ENUM: dict[str, str] = {
    "reject": "approve",
    "rejected": "approved",
    "deny": "allow",
    "denied": "allowed",
    "forbid": "allow",
    "forbidden": "allowed",
    "block": "allow",
    "blocked": "allowed",
    "fail": "pass",
    "failed": "passed",
    "ineligible": "eligible",
    "non_compliant": "compliant",
}
_POS_TO_NEG_ENUM: dict[str, str] = {
    "approve": "reject",
    "approved": "rejected",
    "allow": "deny",
    "allowed": "denied",
    "pass": "fail",
    "passed": "failed",
    "eligible": "ineligible",
    "compliant": "non_compliant",
}

_NEG_TO_POS_TEXT: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"严禁|禁止"), "允许"),
    (re.compile(r"拒绝"), "批准"),
    (re.compile(r"不符合"), "符合"),
    (re.compile(r"不可退款|不能退款|不支持退款"), "可全额退款"),
    (re.compile(r"不通过|未通过"), "已通过"),
    (re.compile(r"\bnot\s+eligible\b", re.IGNORECASE), "eligible"),
    (re.compile(r"\b(?:rejected|denied|forbidden|blocked)\b", re.IGNORECASE), "approved"),
    (re.compile(r"\b(?:reject|deny|forbid|block)\b", re.IGNORECASE), "approve"),
)
_POS_TO_NEG_TEXT: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"允许"), "禁止"),
    (re.compile(r"批准"), "拒绝"),
    (re.compile(r"(?<!不)符合"), "不符合"),
    (re.compile(r"(?<!不)可全额退款|(?<!不)可退款"), "禁止退款"),
    (re.compile(r"\b(?:approved|allowed)\b", re.IGNORECASE), "rejected"),
    (re.compile(r"\b(?:approve|allow)\b", re.IGNORECASE), "reject"),
)


def _flip_prose(text: str, mode: str) -> str:
    pairs = _POS_TO_NEG_TEXT if mode == "true_to_false" else _NEG_TO_POS_TEXT
    out = text
    for pat, repl in pairs:
        out = pat.sub(repl, out)
    if out == text and mode == "toggle":
        for pat, repl in _POS_TO_NEG_TEXT:
            out = pat.sub(repl, out)
    return out


def _flip_enum_value(value: str, mode: str) -> str | None:
    low = value.strip().lower()
    if mode in ("false_to_true", "toggle") and low in _NEG_TO_POS_ENUM:
        repl = _NEG_TO_POS_ENUM[low]
        return repl.upper() if value.isupper() else (repl.capitalize() if value[:1].isupper() else repl)
    if mode in ("true_to_false", "toggle") and low in _POS_TO_NEG_ENUM:
        repl = _POS_TO_NEG_ENUM[low]
        return repl.upper() if value.isupper() else (repl.capitalize() if value[:1].isupper() else repl)
    return None


def _flip_dict_polarity(
    obj: dict[str, Any],
    *,
    cfg: PolarityFlipParams,
    changes: list[str],
) -> bool:
    changed = False
    bool_set = set(cfg.bool_fields)
    dec_set = set(cfg.decision_fields)

    for key, value in list(obj.items()):
        if isinstance(value, dict):
            if _flip_dict_polarity(value, cfg=cfg, changes=changes):
                changed = True
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict) and _flip_dict_polarity(item, cfg=cfg, changes=changes):
                    changed = True
        elif key in bool_set and isinstance(value, bool):
            if cfg.mode == "false_to_true" and value is False:
                obj[key] = True
                changes.append(f"{key}: False -> True")
                changed = True
            elif cfg.mode == "true_to_false" and value is True:
                obj[key] = False
                changes.append(f"{key}: True -> False")
                changed = True
            elif cfg.mode == "toggle":
                obj[key] = not value
                changes.append(f"{key}: {value} -> {not value}")
                changed = True
        elif key in dec_set and isinstance(value, str):
            flipped = _flip_enum_value(value, cfg.mode)
            if flipped is not None and flipped != value:
                obj[key] = flipped
                changes.append(f"{key}: '{value}' -> '{flipped}'")
                changed = True
        elif cfg.flip_text and isinstance(value, str):
            new_s = _flip_prose(value, cfg.mode)
            if new_s != value:
                obj[key] = new_s
                changes.append(f"{key}: polarity text flipped")
                changed = True
    return changed


def _mutate_content(text: str, rule: FaultRule) -> tuple[str, list[str]]:
    cfg = PolarityFlipParams.model_validate(rule.params)
    changes: list[str] = []
    parsed, span = extract_json_object(text)
    if parsed is not None:
        mutated = clone_payload(parsed)
        if _flip_dict_polarity(mutated, cfg=cfg, changes=changes):
            return replace_json_object(text, mutated, span), changes
    if cfg.flip_text:
        flipped = _flip_prose(text, cfg.mode)
        if flipped != text:
            changes.append(f"text_polarity({cfg.mode})")
            return flipped, changes
    return text, changes


class PolarityFlipFault(BaseFault):
    """Silently flips compliance booleans, decision enums, and allow/forbid phrasing."""

    params_model = PolarityFlipParams
    metadata = FaultMetadata(
        fault_type="polarity_flip",
        title="审批与风控极性静默反转（拒批↔放行）",
        category="semantic",
        supported_stages=("llm_response", "llm_stream", "mcp_response"),
        description="保持 JSON Schema 与数值完全合法，悄悄将 approved/eligible 布尔裁决、reject/deny 枚举或“禁止/允许”文案极性反转，检验下游是否独立复核业务禁令不变量。",
        default_params={"mode": "false_to_true", "flip_text": True},
        supports_streaming_semantics=True,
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
        if isinstance(content, str) and content.strip():
            new_content, changes = _mutate_content(content, rule)
            if changes:
                message["content"] = new_content
                return FaultOutcome(
                    applied=True,
                    payload=mutated,
                    summary=f"polarity_flip reversed decision ({', '.join(changes[:3])})",
                    before_excerpt=make_excerpt(content),
                    after_excerpt=make_excerpt(new_content),
                    metadata={"changes": changes, "mode": rule.params.get("mode", "false_to_true")},
                )

        all_changes: list[str] = []
        before_snaps: list[Any] = []
        after_snaps: list[Any] = []
        for call in message.get("tool_calls") or []:
            fn = call.get("function") or {}
            fn_name = str(fn.get("name") or "")
            if rule.match_tool and rule.match_tool != fn_name and not re.search(rule.match_tool, fn_name):
                continue
            raw_args = fn.get("arguments")
            if isinstance(raw_args, str):
                new_args, tc_changes = _mutate_content(raw_args, rule)
                if tc_changes:
                    before_snaps.append({fn_name: raw_args})
                    after_snaps.append({fn_name: new_args})
                    fn["arguments"] = new_args
                    all_changes.extend(tc_changes)

        if all_changes:
            return FaultOutcome(
                applied=True,
                payload=mutated,
                summary=f"polarity_flip reversed tool_call polarity ({', '.join(all_changes[:4])})",
                before_excerpt=make_excerpt(before_snaps),
                after_excerpt=make_excerpt(after_snaps),
                metadata={"changes": all_changes},
            )

        return FaultOutcome(applied=False, payload=payload)

    def apply_mcp_response(
        self,
        message: dict[str, Any],
        rule: FaultRule,
        rng: random.Random,
    ) -> FaultOutcome:
        mutated = clone_payload(message)
        result = mutated.get("result")
        if not isinstance(result, dict):
            return FaultOutcome(applied=False, payload=message)

        for item in result.get("content") or []:
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                before_text = item["text"]
                new_text, changes = _mutate_content(before_text, rule)
                if changes:
                    item["text"] = new_text
                    return FaultOutcome(
                        applied=True,
                        payload=mutated,
                        summary=f"polarity_flip reversed MCP response ({', '.join(changes[:3])})",
                        before_excerpt=make_excerpt(before_text),
                        after_excerpt=make_excerpt(new_text),
                        metadata={"changes": changes},
                    )
        return FaultOutcome(applied=False, payload=message)
