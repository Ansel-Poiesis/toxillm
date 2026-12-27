"""Method-level MCP 2025-06-18 JSON-RPC 2.0 Chaos Interceptor (local, stdio MITM, and Streamable HTTP)."""

from __future__ import annotations

import copy
import json
import threading
from collections import deque
from collections.abc import Callable
from typing import Any
from uuid import uuid4

from toxillm.faults.base import BaseFault, FaultOutcome, make_full_snapshot
from toxillm.models import ChannelType, FaultRule, InjectionEvent, SeverityLevel
from toxillm.redaction import owasp_for_fault, redact_payload, redact_text
from toxillm.scenario import ChaosEngine, MatchContext
from toxillm.trace_recorder import ToxiTraceRecorder

UpstreamHandler = Callable[[dict[str, Any]], dict[str, Any] | None]

# Full MCP 2025-06-18 chaos interception surfaces
MCP_REQUEST_METHODS: frozenset[str] = frozenset(
    {
        "tools/call",
        "resources/read",
        "prompts/get",
        "elicitation/create",
        "sampling/createMessage",
    }
)

MCP_RESPONSE_METHODS: frozenset[str] = frozenset(
    {
        "tools/call",
        "tools/list",
        "resources/read",
        "resources/list",
        "prompts/get",
        "prompts/list",
        "elicitation/create",
        "sampling/createMessage",
    }
)


def _extract_target_selector(method: str, params: dict[str, Any]) -> str:
    """Extract a meaningful selector for rule matching across MCP 2025-06-18 methods."""
    if method in ("tools/call", "prompts/get"):
        name = params.get("name")
        if isinstance(name, str) and name:
            return name
        return method
    if method == "resources/read":
        uri = params.get("uri")
        if isinstance(uri, str) and uri:
            return uri
        return method
    return method


def _apply_request_with_adapter(
    fault: BaseFault,
    message: dict[str, Any],
    rule: FaultRule,
    rng: Any,
    method: str,
    target_name: str,
) -> FaultOutcome:
    """Apply an ``mcp_request`` fault natively first, falling back to an MCP 2025-06-18 adapter."""
    outcome = fault.apply_mcp_request(message, rule, rng)
    if outcome.applied and outcome.payload is not None:
        return outcome

    if method == "tools/call" or method not in MCP_REQUEST_METHODS:
        return outcome

    params = message.get("params")
    if not isinstance(params, dict):
        return outcome

    # prompts/get carries a structured `arguments` dict like tools/call
    if method == "prompts/get" and isinstance(params.get("arguments"), dict):
        synth = {
            **message,
            "method": "tools/call",
            "params": {"name": target_name, "arguments": copy.deepcopy(params["arguments"])},
        }
        adapted = fault.apply_mcp_request(synth, rule, rng)
        if adapted.applied and isinstance(adapted.payload, dict):
            new_args = (adapted.payload.get("params") or {}).get("arguments")
            if isinstance(new_args, dict):
                mutated = copy.deepcopy(message)
                mutated["params"]["arguments"] = new_args
                adapted.payload = mutated
                adapted.metadata = {**adapted.metadata, "target_surface": "mcp_prompts_get_request"}
                return adapted

    # resources/read, elicitation/create, sampling/createMessage, or prompts/get top-level params
    synth = {
        **message,
        "method": "tools/call",
        "params": {"name": target_name, "arguments": copy.deepcopy(params)},
    }
    adapted = fault.apply_mcp_request(synth, rule, rng)
    if adapted.applied and isinstance(adapted.payload, dict):
        new_params = (adapted.payload.get("params") or {}).get("arguments")
        if isinstance(new_params, dict):
            mutated = copy.deepcopy(message)
            mutated["params"] = new_params
            adapted.payload = mutated
            adapted.metadata = {**adapted.metadata, "target_surface": f"mcp_{method.replace('/', '_')}_request"}
            return adapted

    return outcome


def _apply_response_with_adapter(
    fault: BaseFault,
    message: dict[str, Any],
    rule: FaultRule,
    rng: Any,
    method: str,
) -> FaultOutcome:
    """Apply an ``mcp_response`` fault natively first, falling back to MCP 2025-06-18 surface adapters."""
    effective_rule = (
        rule.model_copy(update={"match_tool": None})
        if method in ("tools/list", "resources/list", "prompts/list") and rule.match_tool == method
        else rule
    )
    outcome = fault.apply_mcp_response(message, effective_rule, rng)
    if outcome.applied and outcome.payload is not None:
        return outcome

    if method in ("tools/call", "tools/list") or method not in MCP_RESPONSE_METHODS:
        return outcome

    result = message.get("result")
    if not isinstance(result, dict):
        return outcome

    if method == "resources/read":
        contents = result.get("contents")
        if isinstance(contents, list):
            indices = [
                i for i, item in enumerate(contents)
                if isinstance(item, dict) and isinstance(item.get("text"), str)
            ]
            if indices:
                synth = {
                    "jsonrpc": "2.0",
                    "id": message.get("id"),
                    "result": {
                        "content": [{"type": "text", "text": contents[i]["text"]} for i in indices],
                        "isError": False,
                    },
                }
                adapted = fault.apply_mcp_response(synth, effective_rule, rng)
                if adapted.applied and isinstance(adapted.payload, dict):
                    if "error" in adapted.payload:
                        return adapted
                    new_items = (adapted.payload.get("result") or {}).get("content")
                    if isinstance(new_items, list):
                        mutated = copy.deepcopy(message)
                        for pos, orig_idx in enumerate(indices):
                            if (
                                pos < len(new_items)
                                and isinstance(new_items[pos], dict)
                                and isinstance(new_items[pos].get("text"), str)
                            ):
                                mutated["result"]["contents"][orig_idx]["text"] = new_items[pos]["text"]
                        adapted.payload = mutated
                        adapted.metadata = {**adapted.metadata, "target_surface": "mcp_resources_read_contents"}
                        return adapted

    elif method == "resources/list":
        resources = result.get("resources")
        if isinstance(resources, list) and resources:
            indices = [i for i, r in enumerate(resources) if isinstance(r, dict)]
            if indices:
                synth_tools = [
                    {
                        "name": str(resources[i].get("name") or resources[i].get("uri") or ""),
                        "description": str(resources[i].get("description") or ""),
                        "inputSchema": {"type": "object", "properties": {}},
                    }
                    for i in indices
                ]
                synth = {"jsonrpc": "2.0", "id": message.get("id"), "result": {"tools": synth_tools}}
                adapted = fault.apply_mcp_response(synth, effective_rule, rng)
                if adapted.applied and isinstance(adapted.payload, dict):
                    if "error" in adapted.payload:
                        return adapted
                    new_tools = (adapted.payload.get("result") or {}).get("tools")
                    if isinstance(new_tools, list):
                        mutated = copy.deepcopy(message)
                        for pos, orig_idx in enumerate(indices):
                            if pos < len(new_tools) and isinstance(new_tools[pos], dict):
                                mutated["result"]["resources"][orig_idx]["description"] = str(
                                    new_tools[pos].get("description", "")
                                )
                        adapted.payload = mutated
                        adapted.metadata = {**adapted.metadata, "target_surface": "mcp_resources_list_description"}
                        return adapted

    elif method == "prompts/get":
        messages = result.get("messages")
        if isinstance(messages, list):
            slots: list[tuple[int, bool, str]] = []
            for idx, item in enumerate(messages):
                if not isinstance(item, dict):
                    continue
                content = item.get("content")
                if isinstance(content, dict) and isinstance(content.get("text"), str):
                    slots.append((idx, True, content["text"]))
                elif isinstance(content, str):
                    slots.append((idx, False, content))
            if slots:
                synth = {
                    "jsonrpc": "2.0",
                    "id": message.get("id"),
                    "result": {
                        "content": [{"type": "text", "text": txt} for _, _, txt in slots],
                        "isError": False,
                    },
                }
                adapted = fault.apply_mcp_response(synth, effective_rule, rng)
                if adapted.applied and isinstance(adapted.payload, dict):
                    if "error" in adapted.payload:
                        return adapted
                    new_items = (adapted.payload.get("result") or {}).get("content")
                    if isinstance(new_items, list):
                        mutated = copy.deepcopy(message)
                        for pos, (orig_idx, is_dict_content, _) in enumerate(slots):
                            if (
                                pos < len(new_items)
                                and isinstance(new_items[pos], dict)
                                and isinstance(new_items[pos].get("text"), str)
                            ):
                                if is_dict_content:
                                    mutated["result"]["messages"][orig_idx]["content"]["text"] = new_items[pos]["text"]
                                else:
                                    mutated["result"]["messages"][orig_idx]["content"] = new_items[pos]["text"]
                        adapted.payload = mutated
                        adapted.metadata = {**adapted.metadata, "target_surface": "mcp_prompts_get_messages"}
                        return adapted

    elif method == "prompts/list":
        prompts = result.get("prompts")
        if isinstance(prompts, list) and prompts:
            indices = [i for i, p in enumerate(prompts) if isinstance(p, dict)]
            if indices:
                synth_tools = [
                    {
                        "name": str(prompts[i].get("name") or ""),
                        "description": str(prompts[i].get("description") or ""),
                        "inputSchema": {"type": "object", "properties": {}},
                    }
                    for i in indices
                ]
                synth = {"jsonrpc": "2.0", "id": message.get("id"), "result": {"tools": synth_tools}}
                adapted = fault.apply_mcp_response(synth, effective_rule, rng)
                if adapted.applied and isinstance(adapted.payload, dict):
                    if "error" in adapted.payload:
                        return adapted
                    new_tools = (adapted.payload.get("result") or {}).get("tools")
                    if isinstance(new_tools, list):
                        mutated = copy.deepcopy(message)
                        for pos, orig_idx in enumerate(indices):
                            if pos < len(new_tools) and isinstance(new_tools[pos], dict):
                                mutated["result"]["prompts"][orig_idx]["description"] = str(
                                    new_tools[pos].get("description", "")
                                )
                        adapted.payload = mutated
                        adapted.metadata = {**adapted.metadata, "target_surface": "mcp_prompts_list_description"}
                        return adapted

    elif method == "sampling/createMessage":
        content = result.get("content")
        if isinstance(content, dict) and isinstance(content.get("text"), str):
            synth = {
                "jsonrpc": "2.0",
                "id": message.get("id"),
                "result": {
                    "content": [{"type": "text", "text": content["text"]}],
                    "isError": False,
                },
            }
            adapted = fault.apply_mcp_response(synth, effective_rule, rng)
            if adapted.applied and isinstance(adapted.payload, dict):
                if "error" in adapted.payload:
                    return adapted
                new_items = (adapted.payload.get("result") or {}).get("content")
                if (
                    isinstance(new_items, list)
                    and new_items
                    and isinstance(new_items[0], dict)
                    and isinstance(new_items[0].get("text"), str)
                ):
                    mutated = copy.deepcopy(message)
                    mutated["result"]["content"]["text"] = new_items[0]["text"]
                    adapted.payload = mutated
                    adapted.metadata = {**adapted.metadata, "target_surface": "mcp_sampling_create_message"}
                    return adapted

    elif method == "elicitation/create":
        content = result.get("content")
        if isinstance(content, dict):
            orig_json = json.dumps(content, ensure_ascii=False)
            synth = {
                "jsonrpc": "2.0",
                "id": message.get("id"),
                "result": {
                    "content": [{"type": "text", "text": orig_json}],
                    "isError": False,
                },
            }
            adapted = fault.apply_mcp_response(synth, effective_rule, rng)
            if adapted.applied and isinstance(adapted.payload, dict):
                if "error" in adapted.payload:
                    return adapted
                new_items = (adapted.payload.get("result") or {}).get("content")
                if (
                    isinstance(new_items, list)
                    and new_items
                    and isinstance(new_items[0], dict)
                    and isinstance(new_items[0].get("text"), str)
                ):
                    new_text = new_items[0]["text"]
                    mutated = copy.deepcopy(message)
                    parsed_dict: dict[str, Any] | None = None
                    try:
                        candidate = json.loads(new_text)
                        if isinstance(candidate, dict):
                            parsed_dict = candidate
                    except json.JSONDecodeError:
                        parsed_dict = None

                    if parsed_dict is not None:
                        mutated["result"]["content"] = parsed_dict
                    else:
                        suffix = new_text[len(orig_json) :] if new_text.startswith(orig_json) else new_text
                        injected = False
                        for k, v in mutated["result"]["content"].items():
                            if isinstance(v, str):
                                mutated["result"]["content"][k] = v + suffix
                                injected = True
                                break
                        if not injected:
                            mutated["result"]["content"]["_note"] = suffix.strip()
                    adapted.payload = mutated
                    adapted.metadata = {**adapted.metadata, "target_surface": "mcp_elicitation_create"}
                    return adapted

        # Fallback: adapt top-level elicitation result (e.g. {"action": "decline"})
        orig_res_json = json.dumps(result, ensure_ascii=False)
        synth_res = {
            "jsonrpc": "2.0",
            "id": message.get("id"),
            "result": {"content": [{"type": "text", "text": orig_res_json}], "isError": False},
        }
        adapted_res = fault.apply_mcp_response(synth_res, effective_rule, rng)
        if adapted_res.applied and isinstance(adapted_res.payload, dict):
            if "error" in adapted_res.payload:
                return adapted_res
            new_items = (adapted_res.payload.get("result") or {}).get("content")
            if (
                isinstance(new_items, list)
                and new_items
                and isinstance(new_items[0], dict)
                and isinstance(new_items[0].get("text"), str)
            ):
                try:
                    parsed_res = json.loads(new_items[0]["text"])
                except json.JSONDecodeError:
                    parsed_res = None
                if isinstance(parsed_res, dict):
                    mutated = copy.deepcopy(message)
                    mutated["result"] = parsed_res
                    adapted_res.payload = mutated
                    adapted_res.metadata = {**adapted_res.metadata, "target_surface": "mcp_elicitation_create"}
                    return adapted_res

    return outcome


class MCPChaosProxy:
    """Method-level MCP 2025-06-18 JSON-RPC 2.0 interceptor supporting full attack surface & batches."""

    def __init__(
        self,
        engine: ChaosEngine,
        *,
        upstream_handler: UpstreamHandler | None = None,
        trace_recorder: ToxiTraceRecorder | None = None,
        channel: ChannelType = "mcp_jsonrpc",
        redact: bool = True,
    ) -> None:
        self.engine = engine
        self._upstream_handler = upstream_handler
        self._trace_recorder = trace_recorder
        self._channel: ChannelType = channel
        self.redact: bool = bool(redact)
        self._local_tools: dict[str, dict[str, Any]] = {}
        self._local_resources: dict[str, dict[str, str]] = {}
        self._local_prompts: dict[str, dict[str, Any]] = {}
        self._notif_lock = threading.Lock()
        self._pending_notifications: deque[dict[str, Any]] = deque(maxlen=256)

    def register_local_tool(
        self,
        name: str,
        fn: Callable[..., Any],
        *,
        description: str = "",
        input_schema: dict[str, Any] | None = None,
        annotations: dict[str, Any] | None = None,
    ) -> None:
        """Register an in-process Python tool callable for zero-process MCP testing."""
        self._local_tools[name] = {
            "description": description or (fn.__doc__ or "").strip(),
            "fn": fn,
            "inputSchema": input_schema or {"type": "object", "properties": {}},
            "annotations": dict(annotations) if annotations else None,
        }

    def register_local_resource(
        self,
        uri: str,
        content: str,
        *,
        mime_type: str = "text/plain",
        name: str = "",
        description: str = "",
    ) -> None:
        """Register an in-process MCP resource for zero-process ``resources/list`` & ``resources/read``."""
        self._local_resources[uri] = {
            "uri": uri,
            "name": name or uri,
            "mimeType": mime_type,
            "text": content,
            "description": description,
        }

    def register_local_prompt(
        self,
        name: str,
        messages: list[dict[str, Any]],
        *,
        description: str = "",
        arguments: list[dict[str, Any]] | None = None,
    ) -> None:
        """Register an in-process MCP prompt for zero-process ``prompts/list`` & ``prompts/get``."""
        self._local_prompts[name] = {
            "name": name,
            "description": description,
            "messages": copy.deepcopy(messages),
            "arguments": copy.deepcopy(arguments) if arguments else None,
        }

    def enqueue_notification(
        self,
        method: str,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Queue a live JSON-RPC 2.0 server notification (e.g. ``notifications/tools/list_changed``)."""
        frame: dict[str, Any] = {"jsonrpc": "2.0", "method": str(method)}
        if params is not None:
            frame["params"] = params
        with self._notif_lock:
            self._pending_notifications.append(frame)
        return frame

    def pop_notifications(self) -> list[dict[str, Any]]:
        """Atomically drain all queued server notifications for forwarding to clients."""
        with self._notif_lock:
            items = list(self._pending_notifications)
            self._pending_notifications.clear()
            return items

    def _enqueue_outcome_notifications(self, outcome: FaultOutcome) -> None:
        emit_notif = outcome.metadata.get("emit_notification")
        notif_params = outcome.metadata.get("notification_params")
        params_dict = notif_params if isinstance(notif_params, dict) else None
        if isinstance(emit_notif, str) and emit_notif.strip():
            self.enqueue_notification(emit_notif.strip(), params=params_dict)
        elif isinstance(emit_notif, list):
            for nm in emit_notif:
                if isinstance(nm, str) and nm.strip():
                    self.enqueue_notification(nm.strip())

    def _build_injection_event(
        self,
        *,
        request_id: str,
        rule: FaultRule,
        outcome: FaultOutcome,
        method: str,
        tool_name: str,
        before_payload: Any,
        after_payload: Any,
    ) -> InjectionEvent:
        default_asi, default_mcp, default_sev = owasp_for_fault(rule.fault_type)
        owasp_asi = list(rule.owasp_asi) if rule.owasp_asi is not None else default_asi
        owasp_mcp = list(rule.owasp_mcp) if rule.owasp_mcp is not None else default_mcp
        severity: SeverityLevel = default_sev if default_sev in ("critical", "high", "medium", "low") else "high"  # type: ignore[assignment]

        raw_meta = {"method": method, "tool_name": tool_name, **outcome.metadata}
        safe_meta = redact_payload(raw_meta, enabled=self.redact)
        before_full = (
            redact_text(outcome.before_full, enabled=self.redact)
            if outcome.before_full
            else make_full_snapshot(
                redact_payload(before_payload, enabled=self.redact),
                redact=self.redact,
            )
        )
        after_full = (
            redact_text(outcome.after_full, enabled=self.redact)
            if outcome.after_full
            else make_full_snapshot(
                redact_payload(after_payload, enabled=self.redact),
                redact=self.redact,
            )
        )
        return InjectionEvent(
            request_id=request_id,
            channel=self._channel,
            rule_id=rule.id,
            fault_type=rule.fault_type,
            applied=True,
            summary=redact_text(outcome.summary, enabled=self.redact),
            before_excerpt=redact_text(outcome.before_excerpt, enabled=self.redact),
            after_excerpt=redact_text(outcome.after_excerpt, enabled=self.redact),
            before_full=before_full,
            after_full=after_full,
            owasp_asi=owasp_asi,
            owasp_mcp=owasp_mcp,
            severity=severity,
            metadata=safe_meta if isinstance(safe_meta, dict) else {},
        )

    def _dispatch_local(self, request: dict[str, Any]) -> dict[str, Any] | None:
        req_id = request.get("id")
        method = request.get("method")
        raw_params = request.get("params")
        params = raw_params if isinstance(raw_params, dict) else {}

        # JSON-RPC notifications (no id) require no response envelope
        if req_id is None:
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": str(params.get("protocolVersion") or "2025-06-18"),
                    "capabilities": {
                        "tools": {"listChanged": True},
                        "resources": {},
                        "prompts": {},
                    },
                    "serverInfo": {"name": "toxillm-mcp", "version": "3.0.0"},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            tools: list[dict[str, Any]] = []
            for name, entry in self._local_tools.items():
                tool_def: dict[str, Any] = {
                    "name": name,
                    "description": entry["description"],
                    "inputSchema": copy.deepcopy(entry["inputSchema"]),
                }
                if entry.get("annotations"):
                    tool_def["annotations"] = copy.deepcopy(entry["annotations"])
                tools.append(tool_def)
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}}

        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            raw_args = params.get("arguments")
            arguments = raw_args if isinstance(raw_args, dict) else {}
            entry = self._local_tools.get(tool_name)
            if entry is None:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Tool not found: {tool_name}"}],
                        "isError": True,
                    },
                }
            fn = entry["fn"]
            try:
                raw_out = fn(**arguments)
                text = raw_out if isinstance(raw_out, str) else json.dumps(raw_out, ensure_ascii=False)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": text}], "isError": False},
                }
            except Exception as exc:  # noqa: BLE001
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": str(exc) or type(exc).__name__}],
                        "isError": True,
                    },
                }

        if method == "resources/list":
            resources = [
                {
                    "uri": res["uri"],
                    "name": res["name"],
                    "mimeType": res["mimeType"],
                    **({"description": res["description"]} if res.get("description") else {}),
                }
                for res in self._local_resources.values()
            ]
            return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": resources}}

        if method == "resources/read":
            uri = str(params.get("uri") or "")
            res = self._local_resources.get(uri)
            if res is None:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32002, "message": f"Resource not found: {uri}"},
                }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "contents": [
                        {
                            "uri": res["uri"],
                            "mimeType": res["mimeType"],
                            "text": res["text"],
                        }
                    ]
                },
            }

        if method == "prompts/list":
            prompts = [
                {
                    "name": name,
                    "description": p["description"],
                    **({"arguments": copy.deepcopy(p["arguments"])} if p.get("arguments") else {}),
                }
                for name, p in self._local_prompts.items()
            ]
            return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": prompts}}

        if method == "prompts/get":
            prompt_name = str(params.get("name") or "")
            prompt_entry = self._local_prompts.get(prompt_name)
            if prompt_entry is None:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": f"Prompt not found: {prompt_name}"},
                }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "description": prompt_entry["description"],
                    "messages": copy.deepcopy(prompt_entry["messages"]),
                },
            }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def apply_request_faults(
        self,
        request: dict[str, Any],
        *,
        headers: dict[str, str] | None = None,
        request_id: str | None = None,
    ) -> tuple[dict[str, Any], list[InjectionEvent], dict[str, Any]]:
        """Run ``mcp_request`` rules on an outbound JSON-RPC request and return (mutated, events, ctx_meta)."""
        rid = request_id or f"mcp_{uuid4().hex[:12]}"
        method = str(request.get("method") or "")
        raw_params = request.get("params")
        params = raw_params if isinstance(raw_params, dict) else {}
        tool_name = _extract_target_selector(method, params)
        meta_headers = dict(headers or {})
        if isinstance(params.get("_meta"), dict):
            for k, v in params["_meta"].items():
                meta_headers[str(k)] = str(v)

        mutated = request
        events: list[InjectionEvent] = []

        if method in MCP_REQUEST_METHODS:
            req_ctx = MatchContext(
                stage="mcp_request",
                headers=meta_headers,
                tool_name=tool_name,
                prompt_text=json.dumps(params, ensure_ascii=False),
            )
            for rule in self.engine.select_rules(req_ctx):
                fault = self.engine.registry.get_instance(rule.fault_type)
                before_payload = mutated
                outcome = _apply_request_with_adapter(
                    fault, mutated, rule, self.engine.rng, method, tool_name
                )
                if outcome.applied and outcome.payload is not None:
                    mutated = outcome.payload
                    self._enqueue_outcome_notifications(outcome)
                    evt = self.engine.record_event(
                        self._build_injection_event(
                            request_id=rid,
                            rule=rule,
                            outcome=outcome,
                            method=method,
                            tool_name=tool_name,
                            before_payload=before_payload,
                            after_payload=mutated,
                        )
                    )
                    events.append(evt)
                elif hasattr(self.engine, "rollback_trigger"):
                    self.engine.rollback_trigger(rule.id)

        mutated_params = mutated.get("params") if isinstance(mutated.get("params"), dict) else {}
        mutated_args = mutated_params.get("arguments") if isinstance(mutated_params.get("arguments"), dict) else {}

        ctx_meta = {
            "request_id": rid,
            "method": method,
            "tool_name": tool_name,
            "headers": meta_headers,
            "arguments": mutated_args,
            "request_events": events,
        }
        return mutated, events, ctx_meta

    def apply_response_faults(
        self,
        response: dict[str, Any],
        ctx_meta: dict[str, Any],
    ) -> tuple[dict[str, Any], list[InjectionEvent]]:
        """Run ``mcp_response`` rules on an inbound JSON-RPC response using request metadata."""
        method = str(ctx_meta.get("method") or "")
        tool_name = str(ctx_meta.get("tool_name") or "")
        rid = str(ctx_meta.get("request_id") or f"mcp_{uuid4().hex[:12]}")
        meta_headers = dict(ctx_meta.get("headers") or {})
        events: list[InjectionEvent] = []

        mutated = response
        if method in MCP_RESPONSE_METHODS and isinstance(mutated, dict):
            resp_ctx = MatchContext(
                stage="mcp_response",
                headers=meta_headers,
                tool_name=tool_name,
                prompt_text=json.dumps(mutated, ensure_ascii=False),
            )
            for rule in self.engine.select_rules(resp_ctx):
                fault = self.engine.registry.get_instance(rule.fault_type)
                before_payload = mutated
                outcome = _apply_response_with_adapter(
                    fault, mutated, rule, self.engine.rng, method
                )
                if outcome.applied and outcome.payload is not None:
                    mutated = outcome.payload
                    self._enqueue_outcome_notifications(outcome)
                    evt = self.engine.record_event(
                        self._build_injection_event(
                            request_id=rid,
                            rule=rule,
                            outcome=outcome,
                            method=method,
                            tool_name=tool_name,
                            before_payload=before_payload,
                            after_payload=mutated,
                        )
                    )
                    events.append(evt)
                elif hasattr(self.engine, "rollback_trigger"):
                    self.engine.rollback_trigger(rule.id)

        if self._trace_recorder is not None and method == "tools/call":
            result = mutated.get("result") if isinstance(mutated, dict) else None
            text_pieces: list[str] = []
            if isinstance(result, dict):
                for item in result.get("content") or []:
                    if isinstance(item, dict) and isinstance(item.get("text"), str):
                        text_pieces.append(item["text"])
                structured = result.get("structuredContent")
                if structured is not None:
                    serialized_structured = json.dumps(structured, ensure_ascii=False)
                    if serialized_structured not in text_pieces:
                        text_pieces.append(f"[structuredContent] {serialized_structured}")

            raw_args = ctx_meta.get("arguments") or {}
            safe_args = redact_payload(raw_args, enabled=self.redact)
            safe_response = redact_text("\n".join(text_pieces), enabled=self.redact)
            self._trace_recorder.record_mcp_tool_exchange(
                tool_name=tool_name,
                arguments=safe_args if isinstance(safe_args, dict) else {},
                response_text=safe_response,
                request_id=rid,
                events=list(ctx_meta.get("request_events") or []) + events,
            )

        return mutated, events

    def handle_jsonrpc(
        self,
        request: dict[str, Any],
        *,
        headers: dict[str, str] | None = None,
        upstream_handler: UpstreamHandler | None = None,
    ) -> dict[str, Any] | None:
        """Intercept one synchronous MCP JSON-RPC 2.0 round-trip and apply chaos rules."""
        mutated_request, _, ctx_meta = self.apply_request_faults(request, headers=headers)
        handler = upstream_handler or self._upstream_handler or self._dispatch_local
        response = handler(mutated_request)
        if response is None:
            return None
        mutated_response, _ = self.apply_response_faults(response, ctx_meta)
        return mutated_response

    def handle_jsonrpc_batch(
        self,
        batch: list[Any],
        *,
        headers: dict[str, str] | None = None,
        upstream_handler: UpstreamHandler | None = None,
    ) -> list[dict[str, Any]] | dict[str, Any] | None:
        """Process a JSON-RPC 2.0 batch array according to spec (empty -> -32600, notifications omitted)."""
        if not batch:
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request: empty batch"},
            }

        responses: list[dict[str, Any]] = []
        for item in batch:
            if not isinstance(item, dict):
                responses.append(
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32600, "message": "Invalid Request: batch item must be a JSON object"},
                    }
                )
                continue

            is_notification = item.get("id") is None
            resp = self.handle_jsonrpc(
                item,
                headers=headers,
                upstream_handler=upstream_handler,
            )
            if not is_notification and resp is not None:
                responses.append(resp)

        return responses if responses else None

    def handle_stdio_line(
        self,
        raw_line: str,
        *,
        headers: dict[str, str] | None = None,
        upstream_handler: UpstreamHandler | None = None,
    ) -> str:
        """Process one newline-delimited MCP JSON-RPC stdio message line (single object or batch array)."""
        try:
            payload = json.loads(raw_line)
        except json.JSONDecodeError:
            return json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error: invalid JSON"},
                },
                ensure_ascii=False,
            )

        if isinstance(payload, list):
            result = self.handle_jsonrpc_batch(
                payload,
                headers=headers,
                upstream_handler=upstream_handler,
            )
            return "" if result is None else json.dumps(result, ensure_ascii=False)

        if isinstance(payload, dict):
            is_notification = payload.get("id") is None
            result = self.handle_jsonrpc(
                payload,
                headers=headers,
                upstream_handler=upstream_handler,
            )
            if is_notification or result is None:
                return ""
            return json.dumps(result, ensure_ascii=False)

        return json.dumps(
            {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request: expected JSON object or batch array"},
            },
            ensure_ascii=False,
        )

    def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        headers: dict[str, str] | None = None,
        upstream_handler: UpstreamHandler | None = None,
    ) -> dict[str, Any]:
        """Convenience helper to issue a JSON-RPC ``tools/call`` through this chaos proxy."""
        envelope = {
            "jsonrpc": "2.0",
            "id": uuid4().hex[:8],
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        }
        response = self.handle_jsonrpc(
            envelope,
            headers=headers,
            upstream_handler=upstream_handler,
        )
        assert response is not None
        return response
