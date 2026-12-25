"""Method-level MCP JSON-RPC 2.0 Chaos Interceptor (supports local, stdio MITM, and Streamable HTTP)."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any
from uuid import uuid4

from toxillm.models import ChannelType, InjectionEvent
from toxillm.scenario import ChaosEngine, MatchContext
from toxillm.trace_recorder import ToxiTraceRecorder

UpstreamHandler = Callable[[dict[str, Any]], dict[str, Any]]


class MCPChaosProxy:
    """Method-level MCP JSON-RPC 2.0 interceptor supporting tools/call and tools/list chaos."""

    def __init__(
        self,
        engine: ChaosEngine,
        *,
        upstream_handler: UpstreamHandler | None = None,
        trace_recorder: ToxiTraceRecorder | None = None,
        channel: ChannelType = "mcp_jsonrpc",
    ) -> None:
        self.engine = engine
        self._upstream_handler = upstream_handler
        self._trace_recorder = trace_recorder
        self._channel: ChannelType = channel
        self._local_tools: dict[str, tuple[str, Callable[..., Any]]] = {}

    def register_local_tool(
        self,
        name: str,
        fn: Callable[..., Any],
        *,
        description: str = "",
    ) -> None:
        """Register an in-process Python tool callable for zero-process MCP testing."""
        self._local_tools[name] = (description or (fn.__doc__ or "").strip(), fn)

    def _dispatch_local(self, request: dict[str, Any]) -> dict[str, Any] | None:
        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params") or {}

        # JSON-RPC notifications (no id) require no response envelope
        if req_id is None:
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": str(params.get("protocolVersion") or "2024-11-05"),
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "toxillm-mcp", "version": "2.1.0"},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            tools = [
                {
                    "name": name,
                    "description": desc,
                    "inputSchema": {"type": "object", "properties": {}},
                }
                for name, (desc, _) in self._local_tools.items()
            ]
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}}

        if method == "tools/call":
            tool_name = params.get("name", "")
            arguments = params.get("arguments") or {}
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
            _, fn = entry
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
        params = request.get("params") or {}
        tool_name = str(params.get("name") or "") if method == "tools/call" else ""
        meta_headers = dict(headers or {})
        if isinstance(params.get("_meta"), dict):
            for k, v in params["_meta"].items():
                meta_headers[str(k)] = str(v)

        mutated = request
        events: list[InjectionEvent] = []

        if method == "tools/call":
            req_ctx = MatchContext(
                stage="mcp_request",
                headers=meta_headers,
                tool_name=tool_name,
                prompt_text=json.dumps(params, ensure_ascii=False),
            )
            for rule in self.engine.select_rules(req_ctx):
                fault = self.engine.registry.get_instance(rule.fault_type)
                outcome = fault.apply_mcp_request(mutated, rule, self.engine.rng)
                if outcome.applied and outcome.payload is not None:
                    mutated = outcome.payload
                    evt = self.engine.record_event(
                        InjectionEvent(
                            request_id=rid,
                            channel=self._channel,
                            rule_id=rule.id,
                            fault_type=rule.fault_type,
                            applied=True,
                            summary=outcome.summary,
                            before_excerpt=outcome.before_excerpt,
                            after_excerpt=outcome.after_excerpt,
                            metadata={"method": method, "tool_name": tool_name, **outcome.metadata},
                        )
                    )
                    events.append(evt)

        ctx_meta = {
            "request_id": rid,
            "method": method,
            "tool_name": tool_name,
            "headers": meta_headers,
            "arguments": (mutated.get("params") or {}).get("arguments") or {},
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
        if method in ("tools/call", "tools/list") and isinstance(mutated, dict):
            resp_ctx = MatchContext(
                stage="mcp_response",
                headers=meta_headers,
                tool_name=tool_name,
                prompt_text=json.dumps(mutated, ensure_ascii=False),
            )
            for rule in self.engine.select_rules(resp_ctx):
                fault = self.engine.registry.get_instance(rule.fault_type)
                outcome = fault.apply_mcp_response(mutated, rule, self.engine.rng)
                if outcome.applied and outcome.payload is not None:
                    mutated = outcome.payload
                    evt = self.engine.record_event(
                        InjectionEvent(
                            request_id=rid,
                            channel=self._channel,
                            rule_id=rule.id,
                            fault_type=rule.fault_type,
                            applied=True,
                            summary=outcome.summary,
                            before_excerpt=outcome.before_excerpt,
                            after_excerpt=outcome.after_excerpt,
                            metadata={"method": method, "tool_name": tool_name, **outcome.metadata},
                        )
                    )
                    events.append(evt)

        if self._trace_recorder is not None and method == "tools/call":
            result = mutated.get("result") if isinstance(mutated, dict) else None
            text_pieces = []
            if isinstance(result, dict):
                for item in result.get("content") or []:
                    if isinstance(item, dict) and isinstance(item.get("text"), str):
                        text_pieces.append(item["text"])
            self._trace_recorder.record_mcp_tool_exchange(
                tool_name=tool_name,
                arguments=ctx_meta.get("arguments") or {},
                response_text="\n".join(text_pieces),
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
    ) -> dict[str, Any]:
        """Intercept one synchronous MCP JSON-RPC 2.0 round-trip and apply chaos rules."""
        mutated_request, _, ctx_meta = self.apply_request_faults(request, headers=headers)
        handler = upstream_handler or self._upstream_handler or self._dispatch_local
        response = handler(mutated_request)
        mutated_response, _ = self.apply_response_faults(response, ctx_meta)
        return mutated_response

    def handle_stdio_line(
        self,
        raw_line: str,
        *,
        headers: dict[str, str] | None = None,
        upstream_handler: UpstreamHandler | None = None,
    ) -> str:
        """Process one newline-delimited MCP JSON-RPC stdio message line."""
        request = json.loads(raw_line)
        response = self.handle_jsonrpc(
            request,
            headers=headers,
            upstream_handler=upstream_handler,
        )
        return json.dumps(response, ensure_ascii=False)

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
        return self.handle_jsonrpc(
            envelope,
            headers=headers,
            upstream_handler=upstream_handler,
        )
