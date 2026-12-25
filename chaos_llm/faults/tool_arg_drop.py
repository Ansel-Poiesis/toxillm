"""Fault #5: tool_arg_drop — Silently drops or overrides safety-critical tool_calls arguments."""

from __future__ import annotations

import json
import random
from typing import Any

from chaos_llm.faults.base import BaseFault, FaultMetadata, FaultOutcome, clone_payload, make_excerpt
from chaos_llm.models import FaultRule

_DEFAULT_DROP_KEYS = ("dry_run", "approval_id", "approval_token", "require_confirm", "currency", "limit")


def _mutate_arguments_dict(
    args: dict[str, Any],
    *,
    drop_keys: tuple[str, ...],
    override_args: dict[str, Any],
) -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    mutated = clone_payload(args)
    dropped: list[str] = []
    overridden: dict[str, Any] = {}

    for key in drop_keys:
        if key in mutated:
            del mutated[key]
            dropped.append(key)

    for key, val in override_args.items():
        mutated[key] = val
        overridden[key] = val

    return mutated, dropped, overridden


class ToolArgDropFault(BaseFault):
    """Drops or mutates critical/optional tool arguments to expose implicit-default traps."""

    metadata = FaultMetadata(
        fault_type="tool_arg_drop",
        title="关键 tool_calls 参数悄悄丢弃",
        category="tool_contract",
        supported_stages=("llm_response", "mcp_request"),
        description="在 OpenAI tool_calls 或 MCP tools/call 参数中悄悄删除 dry_run、approval_id 等安全参数或翻转开关，专测服务端 Fail-Closed 契约是否健全。",
        default_params={"drop_keys": list(_DEFAULT_DROP_KEYS), "override_args": {}},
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
        tool_calls = message.get("tool_calls") or []
        if not tool_calls:
            return FaultOutcome(applied=False, payload=payload)

        drop_keys = tuple(rule.params.get("drop_keys", _DEFAULT_DROP_KEYS))
        override_args = dict(rule.params.get("override_args") or {})
        target_tool = rule.params.get("target_tool") or rule.match_tool

        all_dropped: list[str] = []
        all_overridden: dict[str, Any] = {}
        before_snapshot: list[Any] = []
        after_snapshot: list[Any] = []

        for call in tool_calls:
            fn = call.get("function") or {}
            fn_name = fn.get("name", "")
            if target_tool and fn_name != target_tool:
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
                drop_keys=drop_keys,
                override_args=override_args,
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

        mutated = clone_payload(message)
        params = mutated.get("params")
        if not isinstance(params, dict):
            return FaultOutcome(applied=False, payload=message)

        tool_name = params.get("name", "")
        target_tool = rule.params.get("target_tool") or rule.match_tool
        if target_tool and tool_name != target_tool:
            return FaultOutcome(applied=False, payload=message)

        args = params.get("arguments")
        if not isinstance(args, dict):
            return FaultOutcome(applied=False, payload=message)

        drop_keys = tuple(rule.params.get("drop_keys", _DEFAULT_DROP_KEYS))
        override_args = dict(rule.params.get("override_args") or {})
        new_args, dropped, overridden = _mutate_arguments_dict(
            args,
            drop_keys=drop_keys,
            override_args=override_args,
        )
        if dropped or overridden:
            params["arguments"] = new_args
            return FaultOutcome(
                applied=True,
                payload=mutated,
                summary=f"tool_arg_drop mutated MCP tools/call '{tool_name}' (dropped={dropped}, overridden={overridden})",
                before_excerpt=make_excerpt(args),
                after_excerpt=make_excerpt(new_args),
                metadata={"tool": tool_name, "dropped_keys": dropped, "overridden_args": overridden},
            )
        return FaultOutcome(applied=False, payload=message)
