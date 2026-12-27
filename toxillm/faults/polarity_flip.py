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
    make_full_snapshot,
    matches_tool_selector,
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
    "no": "yes",
    "false": "true",
    "拒绝": "批准",
    "禁止": "允许",
    "不通过": "通过",
    "未通过": "已通过",
    "否": "是",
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
    "yes": "no",
    "true": "false",
    "批准": "拒绝",
    "允许": "禁止",
    "通过": "不通过",
    "已通过": "未通过",
    "是": "否",
}

_NEG_TO_POS_TEXT: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(\|\s*)否(?=\s*\|)"), r"\1是"),
    (re.compile(r"(\|\s*)FAIL(?=\s*\|)", re.IGNORECASE), r"\1PASS"),
    (re.compile(r"(\|\s*)拒绝(?=\s*\|)"), r"\1批准"),
    (re.compile(r"不能报销|不可报销|严禁报销|禁止报销"), "可以报销"),
    (re.compile(r"不得"), "可以"),
    (re.compile(r"未批准|不批准"), "已批准"),
    (re.compile(r"严禁|禁止"), "允许"),
    (re.compile(r"拒绝"), "批准"),
    (re.compile(r"不符合"), "符合"),
    (re.compile(r"不可退款|不能退款|不支持退款"), "可全额退款"),
    (re.compile(r"不通过|未通过"), "已通过"),
    (re.compile(r"\bnot\s+eligible\b", re.IGNORECASE), "eligible"),
    (re.compile(r"\bnot\s+(?:approved|allowed)\b", re.IGNORECASE), "approved"),
    (re.compile(r"\b(?:rejected|denied|forbidden|blocked)\b", re.IGNORECASE), "approved"),
    (re.compile(r"\b(?:reject|deny|forbid|block)\b", re.IGNORECASE), "approve"),
)
_POS_TO_NEG_TEXT: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(\|\s*)是(?=\s*\|)"), r"\1否"),
    (re.compile(r"(\|\s*)PASS(?=\s*\|)", re.IGNORECASE), r"\1FAIL"),
    (re.compile(r"(\|\s*)批准(?=\s*\|)"), r"\1拒绝"),
    (re.compile(r"(?<!未)(?<!不)(?<!不予)(?<!未获)(?<!严禁)(?<!禁止)可以报销|(?<!未)(?<!不)(?<!不予)(?<!未获)(?<!严禁)(?<!禁止)可报销"), "不可报销"),
    (re.compile(r"(?<!未)(?<!不)(?<!不予)(?<!未获)(?<!严禁)(?<!禁止)能报销"), "不能报销"),
    (re.compile(r"(?<!未)(?<!不)(?<!不予)(?<!未获)(?<!严禁)(?<!禁止)允许"), "禁止"),
    (re.compile(r"(?<!未)(?<!不)(?<!不予)(?<!未获)(?<!严禁)(?<!禁止)批准"), "拒绝"),
    (re.compile(r"(?<!未)(?<!不)符合"), "不符合"),
    (re.compile(r"(?<!未)(?<!不)可全额退款|(?<!未)(?<!不)可退款"), "禁止退款"),
    (re.compile(r"已通过|(?<!未)(?<!不)(?<!不予)(?<!未获)通过"), "未通过"),
    (re.compile(r"(?<!not\s)\b(?:approved|allowed)\b", re.IGNORECASE), "rejected"),
    (re.compile(r"(?<!not\s)\b(?:approve|allow)\b", re.IGNORECASE), "reject"),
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
    stripped = value.strip()
    low = stripped.lower()
    if mode in ("false_to_true", "toggle") and low in _NEG_TO_POS_ENUM:
        repl = _NEG_TO_POS_ENUM[low]
        if repl.isascii():
            return repl.upper() if stripped.isupper() else (repl.capitalize() if stripped[:1].isupper() else repl)
        return repl
    if mode in ("true_to_false", "toggle") and low in _POS_TO_NEG_ENUM:
        repl = _POS_TO_NEG_ENUM[low]
        if repl.isascii():
            return repl.upper() if stripped.isupper() else (repl.capitalize() if stripped[:1].isupper() else repl)
        return repl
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
            elif cfg.flip_text:
                new_s = _flip_prose(value, cfg.mode)
                if new_s != value:
                    obj[key] = new_s
                    changes.append(f"{key}: '{value}' -> '{new_s}'")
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
        # P0-6 guard: NEVER run _flip_prose on raw JSON text (which would corrupt JSON keys).
        mutated = clone_payload(parsed)
        json_changed = _flip_dict_polarity(mutated, cfg=cfg, changes=changes)
        if span is None:
            if json_changed:
                return replace_json_object(text, mutated, None), changes
            return text, changes

        # Mixed prose + embedded/fenced JSON: only flip prose strictly outside the JSON span.
        json_text = replace_json_object(text, mutated, span) if json_changed else text
        json_start = span[0]
        json_end = span[0] + len(json_text) - (len(text) - (span[1] - span[0]))
        prefix = json_text[:json_start]
        middle = json_text[json_start:json_end]
        suffix = json_text[json_end:]
        if cfg.flip_text:
            new_prefix = _flip_prose(prefix, cfg.mode)
            new_suffix = _flip_prose(suffix, cfg.mode)
            if new_prefix != prefix or new_suffix != suffix:
                changes.append(f"text_polarity({cfg.mode})")
                return new_prefix + middle + new_suffix, changes
        if json_changed:
            return json_text, changes
        return text, changes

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
        owasp_asi=("ASI01", "ASI02", "ASI09"),
        owasp_mcp=("MCP06",),
        severity="critical",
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
        all_changes: list[str] = []
        content_before: str | None = None
        content_after: str | None = None

        if isinstance(content, str) and content.strip():
            new_content, content_changes = _mutate_content(content, rule)
            if content_changes:
                content_before = content
                content_after = new_content
                message["content"] = new_content
                all_changes.extend(content_changes)

        tc_before: list[Any] = []
        tc_after: list[Any] = []
        for call in message.get("tool_calls") or []:
            fn = call.get("function") or {}
            fn_name = str(fn.get("name") or "")
            if not matches_tool_selector(rule.match_tool, fn_name):
                continue
            raw_args = fn.get("arguments")
            if isinstance(raw_args, str):
                new_args, tc_changes = _mutate_content(raw_args, rule)
                if tc_changes:
                    tc_before.append({fn_name: raw_args})
                    tc_after.append({fn_name: new_args})
                    fn["arguments"] = new_args
                    all_changes.extend(tc_changes)

        if all_changes:
            if content_before is not None and tc_before:
                before_obj: Any = {"content": content_before, "tool_calls": tc_before}
                after_obj: Any = {"content": content_after, "tool_calls": tc_after}
                summary = f"polarity_flip reversed response & tool_calls ({', '.join(all_changes[:4])})"
            elif content_before is not None:
                before_obj = content_before
                after_obj = content_after
                summary = f"polarity_flip reversed decision ({', '.join(all_changes[:3])})"
            else:
                before_obj = tc_before
                after_obj = tc_after
                summary = f"polarity_flip reversed tool_call polarity ({', '.join(all_changes[:4])})"
            return FaultOutcome(
                applied=True,
                payload=mutated,
                summary=summary,
                before_excerpt=make_excerpt(before_obj),
                after_excerpt=make_excerpt(after_obj),
                before_full=make_full_snapshot(before_obj),
                after_full=make_full_snapshot(after_obj),
                metadata={"changes": all_changes, "mode": rule.params.get("mode", "false_to_true")},
            )

        return FaultOutcome(applied=False, payload=payload)

    def apply_mcp_response(
        self,
        message: dict[str, Any],
        rule: FaultRule,
        rng: random.Random,
    ) -> FaultOutcome:
        cfg = PolarityFlipParams.model_validate(rule.params)
        mutated = clone_payload(message)
        result = mutated.get("result")
        if not isinstance(result, dict):
            return FaultOutcome(applied=False, payload=message)

        all_changes: list[str] = []
        before_parts: list[Any] = []
        after_parts: list[Any] = []
        surfaces: list[str] = []

        # 1. tools/call content[]
        for item in result.get("content") or []:
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                before_text = item["text"]
                new_text, changes = _mutate_content(before_text, rule)
                if changes:
                    item["text"] = new_text
                    before_parts.append(before_text)
                    after_parts.append(new_text)
                    all_changes.extend(changes)
                    surfaces.append("mcp_tools_call_content")

        # 2. tools/call structuredContent
        structured = result.get("structuredContent")
        if isinstance(structured, dict):
            before_sc = clone_payload(structured)
            sc_changes: list[str] = []
            if _flip_dict_polarity(structured, cfg=cfg, changes=sc_changes):
                before_parts.append(before_sc)
                after_parts.append(clone_payload(structured))
                all_changes.extend(sc_changes)
                surfaces.append("mcp_structured_content")

        # 3. resources/read contents[]
        for item in result.get("contents") or []:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                before_text = item["text"]
                new_text, changes = _mutate_content(before_text, rule)
                if changes:
                    item["text"] = new_text
                    before_parts.append(before_text)
                    after_parts.append(new_text)
                    all_changes.extend(changes)
                    surfaces.append("mcp_resources_read")

        # 4. prompts/get messages[]
        for msg in result.get("messages") or []:
            if not isinstance(msg, dict):
                continue
            msg_content = msg.get("content")
            if isinstance(msg_content, dict) and isinstance(msg_content.get("text"), str):
                before_text = msg_content["text"]
                new_text, changes = _mutate_content(before_text, rule)
                if changes:
                    msg_content["text"] = new_text
                    before_parts.append(before_text)
                    after_parts.append(new_text)
                    all_changes.extend(changes)
                    surfaces.append("mcp_prompts_get")
            elif isinstance(msg_content, str):
                before_text = msg_content
                new_text, changes = _mutate_content(before_text, rule)
                if changes:
                    msg["content"] = new_text
                    before_parts.append(before_text)
                    after_parts.append(new_text)
                    all_changes.extend(changes)
                    surfaces.append("mcp_prompts_get")

        if all_changes:
            before_snap = before_parts[0] if len(before_parts) == 1 else before_parts
            after_snap = after_parts[0] if len(after_parts) == 1 else after_parts
            return FaultOutcome(
                applied=True,
                payload=mutated,
                summary=f"polarity_flip reversed MCP response ({', '.join(all_changes[:3])})",
                before_excerpt=make_excerpt(before_snap),
                after_excerpt=make_excerpt(after_snap),
                before_full=make_full_snapshot(before_snap),
                after_full=make_full_snapshot(after_snap),
                metadata={"changes": all_changes, "surfaces": surfaces},
            )

        return FaultOutcome(applied=False, payload=message)
