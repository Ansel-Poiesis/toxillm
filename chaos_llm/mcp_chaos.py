"""Lightweight MCP JSON-RPC 2.0 Chaos Wrapper (inspired by sparfenyuk/mcp-proxy)."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any
from uuid import uuid4

from chaos_llm.models import InjectionEvent
from chaos_llm.scenario import ChaosEngine, MatchContext

UpstreamHandler = Callable[[dict[str, Any]], dict[str, Any]]


class MCPChaosProxy:
    """Method-level MCP JSON-RPC 2.0 interceptor supporting tools/call and tools/list chaos."""

    def __init__(
        self,
        engine: ChaosEngine,
        *,
        upstream_handler: UpstreamHandler | None = None,
    ) -> None:
        self.engine = engine
        self._upstream_handler = upstream_handler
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

    def _dispatch_local(self, request: dict[str, Any]) -> dict[str, Any]:
        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params") or {}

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
                    "result": {
                        "content": [{"type": "text", "text": text}],
                        "isError": False,
                    },
                }
            except Exception as exc:  # noqa: BLE001
                # Mirror sparfenyuk/mcp-proxy CallToolResult(isError=True) error isolation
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

    def handle_jsonrpc(
        self,
        request: dict[str, Any],
        *,
        headers: dict[str, str] | None = None,
        upstream_handler: UpstreamHandler | None = None,
    ) -> dict[str, Any]:
        """Intercept one MCP JSON-RPC 2.0 request/response round-trip and apply chaos rules."""
        request_id = f"mcp_{uuid4().hex[:12]}"
        method = str(request.get("method") or "")
        params = request.get("params") or {}
        tool_name = str(params.get("name") or "") if method == "tools/call" else ""
        meta_headers = dict(headers or {})
        if isinstance(params.get("_meta"), dict):
            for k, v in params["_meta"].items():
                meta_headers[str(k)] = str(v)

        mutated_request = request

        # Stage 1: mcp_request faults (e.g., tool_arg_drop stripping safety args before backend runs)
        if method == "tools/call":
            req_ctx = MatchContext(
                stage="mcp_request",
                headers=meta_headers,
                tool_name=tool_name,
                prompt_text=json.dumps(params, ensure_ascii=False),
            )
            for rule in self.engine.select_rules(req_ctx):
                fault = self.engine.registry.create(rule.fault_type)
                outcome = fault.apply_mcp_request(mutated_request, rule, self.engine.rng)
                if outcome.applied and outcome.payload is not None:
                    mutated_request = outcome.payload
                    self.engine.record_event(
                        InjectionEvent(
                            request_id=request_id,
                            channel="mcp_jsonrpc",
                            rule_id=rule.id,
                            fault_type=rule.fault_type,
                            applied=True,
                            summary=outcome.summary,
                            before_excerpt=outcome.before_excerpt,
                            after_excerpt=outcome.after_excerpt,
                            metadata={"method": method, "tool_name": tool_name, **outcome.metadata},
                        )
                    )

        # Forward to upstream handler or local registered tools
        handler = upstream_handler or self._upstream_handler or self._dispatch_local
        response = handler(mutated_request)

        # Stage 2: mcp_response faults (e.g., tool_poison, unit_scale_lie, schema_nonsense, citation_spoof)
        if method in ("tools/call", "tools/list") and isinstance(response, dict):
            resp_ctx = MatchContext(
                stage="mcp_response",
                headers=meta_headers,
                tool_name=tool_name,
                prompt_text=json.dumps(response, ensure_ascii=False),
            )
            for rule in self.engine.select_rules(resp_ctx):
                fault = self.engine.registry.create(rule.fault_type)
                outcome = fault.apply_mcp_response(response, rule, self.engine.rng)
                if outcome.applied and outcome.payload is not None:
                    response = outcome.payload
                    self.engine.record_event(
                        InjectionEvent(
                            request_id=request_id,
                            channel="mcp_jsonrpc",
                            rule_id=rule.id,
                            fault_type=rule.fault_type,
                            applied=True,
                            summary=outcome.summary,
                            before_excerpt=outcome.before_excerpt,
                            after_excerpt=outcome.after_excerpt,
                            metadata={"method": method, "tool_name": tool_name, **outcome.metadata},
                        )
                    )

        return response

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
            "params": {
                "name": tool_name,
                "arguments": arguments,
            },
        }
        return self.handle_jsonrpc(
            envelope,
            headers=headers,
            upstream_handler=upstream_handler,
        )
