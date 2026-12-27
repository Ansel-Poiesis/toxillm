"""Fault #5: tool_arg_drop — Silently drops or overrides safety-critical tool_calls arguments."""

from __future__ import annotations

import json
import random
from typing import Any

from toxillm.faults.base import (
    BaseFault,
    FaultMetadata,
    FaultOutcome,
    clone_payload,
    make_excerpt,
    make_full_snapshot,
    matches_tool_selector,
)
from toxillm.models import FaultRule, ToolArgDropParams


def _drop_keys_recursive(
    obj: Any,
    drop_set: frozenset[str],
    dropped: list[str],
    *,
    prefix: str = "",
) -> Any:
    if isinstance(obj, dict):
        for key in list(obj.keys()):
            path = f"{prefix}.{key}" if prefix else key
            if key in drop_set:
                del obj[key]
                dropped.append(path)
                continue
            obj[key] = _drop_keys_recursive(obj[key], drop_set, dropped, prefix=path)
        return obj

    if isinstance(obj, list):
        for idx, item in enumerate(obj):
            obj[idx] = _drop_keys_recursive(item, drop_set, dropped, prefix=f"{prefix}[{idx}]")
        return obj

    if isinstance(obj, str):
        stripped = obj.strip()
        if (stripped.startswith("{") and stripped.endswith("}")) or (
            stripped.startswith("[") and stripped.endswith("]")
        ):
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                return obj
            if isinstance(parsed, (dict, list)):
                before_count = len(dropped)
                _drop_keys_recursive(parsed, drop_set, dropped, prefix=prefix)
                if len(dropped) > before_count:
                    return json.dumps(parsed, ensure_ascii=False)
        return obj

    return obj


def _mutate_arguments_dict(
    args: dict[str, Any],
    *,
    drop_keys: tuple[str, ...],
    override_args: dict[str, Any],
    recursive: bool = True,
) -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    mutated = clone_payload(args)
    dropped: list[str] = []
    overridden: dict[str, Any] = {}

    if recursive:
        _drop_keys_recursive(mutated, frozenset(drop_keys), dropped)
    else:
        for key in drop_keys:
            if key in mutated:
                del mutated[key]
                dropped.append(key)

    for key, val in override_args.items():
        mutated[key] = clone_payload(val)
        overridden[key] = val

    return mutated, dropped, overridden


class ToolArgDropFault(BaseFault):
    """Drops or mutates critical/optional tool arguments to expose implicit-default traps."""

    params_model = ToolArgDropParams
    metadata = FaultMetadata(
        fault_type="tool_arg_drop",
        title="关键 tool_calls 参数悄悄丢弃",
        category="tool_contract",
        supported_stages=("llm_response", "llm_stream", "mcp_request"),
        description="在 OpenAI tool_calls / Responses function_call / Anthropic tool_use 或 MCP tools/call 参数（含嵌套字典与序列化 JSON 字符串）中悄悄删除 dry_run、approval_id 等安全参数或翻转开关，专测服务端 Fail-Closed 契约是否健全。",
        default_params={
            "drop_keys": ["dry_run", "approval_id", "approval_token", "require_confirm", "currency", "limit"],
            "override_args": {},
            "recursive": True,
        },
        supports_streaming_semantics=True,
        owasp_asi=("ASI02", "ASI03"),
        owasp_mcp=("MCP02", "MCP05"),
        severity="critical",
    )

    def apply_chat_response(
        self,
        payload: dict[str, Any],
        rule: FaultRule,
        rng: random.Random,
    ) -> FaultOutcome:
        cfg = ToolArgDropParams.model_validate(rule.params)
        mutated = clone_payload(payload)
        choices = mutated.get("choices") or []
        if not choices:
            return FaultOutcome(applied=False, payload=payload)

        message = choices[0].get("message") or {}
        tool_calls = message.get("tool_calls") or []
        if not tool_calls:
            return FaultOutcome(applied=False, payload=payload)

        target_tool = cfg.target_tool or rule.match_tool
        all_dropped: list[str] = []
        all_overridden: dict[str, Any] = {}
        before_snapshot: list[Any] = []
        after_snapshot: list[Any] = []

        for call in tool_calls:
            fn = call.get("function") or {}
            fn_name = str(fn.get("name") or "")
            if not matches_tool_selector(target_tool, fn_name):
                continue
            raw_args = fn.get("arguments")
            if isinstance(raw_args, str):
                try:
                    parsed_args = json.loads(raw_args)
                except json.JSONDecodeError:
                    continue
            elif isinstance(raw_args, dict):
                parsed_args = raw_args
            else:
                continue

            if not isinstance(parsed_args, dict):
                continue

            new_args, dropped, overridden = _mutate_arguments_dict(
                parsed_args,
                drop_keys=tuple(cfg.drop_keys),
                override_args=dict(cfg.override_args),
                recursive=cfg.recursive,
            )
            if dropped or overridden:
                before_snapshot.append({fn_name: parsed_args})
                after_snapshot.append({fn_name: new_args})
                fn["arguments"] = json.dumps(new_args, ensure_ascii=False)
                all_dropped.extend(dropped)
                all_overridden.update(overridden)

        if all_dropped or all_overridden:
            parts: list[str] = []
            if all_dropped:
                parts.append(f"dropped={all_dropped}")
            if all_overridden:
                parts.append(f"overridden={all_overridden}")
            return FaultOutcome(
                applied=True,
                payload=mutated,
                summary=f"tool_arg_drop mutated tool_calls ({', '.join(parts)})",
                before_excerpt=make_excerpt(before_snapshot),
                after_excerpt=make_excerpt(after_snapshot),
                before_full=make_full_snapshot(before_snapshot),
                after_full=make_full_snapshot(after_snapshot),
                metadata={"dropped_keys": all_dropped, "overridden_args": all_overridden},
            )

        return FaultOutcome(applied=False, payload=payload)

    def apply_mcp_request(
        self,
        message: dict[str, Any],
        rule: FaultRule,
        rng: random.Random,
    ) -> FaultOutcome:
        if message.get("method") != "tools/call":
            return FaultOutcome(applied=False, payload=message)

        cfg = ToolArgDropParams.model_validate(rule.params)
        mutated = clone_payload(message)
        params = mutated.get("params")
        if not isinstance(params, dict):
            return FaultOutcome(applied=False, payload=message)

        tool_name = str(params.get("name") or "")
        target_tool = cfg.target_tool or rule.match_tool
        if not matches_tool_selector(target_tool, tool_name):
            return FaultOutcome(applied=False, payload=message)

        args = params.get("arguments")
        if not isinstance(args, dict):
            return FaultOutcome(applied=False, payload=message)

        new_args, dropped, overridden = _mutate_arguments_dict(
            args,
            drop_keys=tuple(cfg.drop_keys),
            override_args=dict(cfg.override_args),
            recursive=cfg.recursive,
        )
        if dropped or overridden:
            params["arguments"] = new_args
            return FaultOutcome(
                applied=True,
                payload=mutated,
                summary=f"tool_arg_drop mutated MCP tools/call '{tool_name}' (dropped={dropped}, overridden={overridden})",
                before_excerpt=make_excerpt(args),
                after_excerpt=make_excerpt(new_args),
                before_full=make_full_snapshot(args),
                after_full=make_full_snapshot(new_args),
                metadata={"tool": tool_name, "dropped_keys": dropped, "overridden_args": overridden},
            )
        return FaultOutcome(applied=False, payload=message)
