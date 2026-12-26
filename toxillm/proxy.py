"""FastAPI multi-protocol Chaos Proxy (OpenAI Chat/Responses, Anthropic Messages, Streamable HTTP MCP)."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse

from toxillm.cassette import VCRCassette, compute_request_fingerprint
from toxillm.faults import FaultRegistry, default_registry
from toxillm.mcp_chaos import MCPChaosProxy
from toxillm.models import ChannelType, ChaosScenario, FaultRule, InjectionEvent, RulePatch, UpstreamMode
from toxillm.protocols import (
    anthropic_sse_to_normalized_chat,
    anthropic_to_normalized_chat,
    anthropic_to_sse_chunks,
    completion_to_sse_chunks,
    extract_prompt_text,
    extract_tool_names,
    generate_mock_chat_completion,
    normalize_upstream_url,
    normalized_chat_to_anthropic,
    normalized_chat_to_responses,
    responses_sse_to_normalized_chat,
    responses_to_normalized_chat,
    responses_to_sse_chunks,
    sse_chunks_to_chat_completion,
)
from toxillm.scenario import ChaosEngine, MatchContext
from toxillm.trace_recorder import ToxiTraceRecorder

logger = logging.getLogger("toxillm.proxy")

__version__ = "2.1.0"

_ENDPOINT_PATHS = {
    "openai_chat": "/v1/chat/completions",
    "openai_responses": "/v1/responses",
    "anthropic": "/v1/messages",
}


def _channel_for(protocol: str, is_stream: bool) -> ChannelType:
    if protocol == "anthropic":
        return "anthropic_sse" if is_stream else "anthropic_http"
    if protocol == "openai_responses":
        return "openai_responses"
    return "openai_sse" if is_stream else "openai_http"


def _is_terminal_line(line: str) -> bool:
    return (
        "[DONE]" in line
        or "message_stop" in line
        or "response.completed" in line
    )


def _extract_returned_tools(chat_payload: dict[str, Any]) -> list[str]:
    choice0 = (chat_payload.get("choices") or [{}])[0]
    msg = choice0.get("message") or {}
    return [
        str((tc.get("function") or {}).get("name") or "")
        for tc in (msg.get("tool_calls") or [])
        if isinstance(tc, dict)
    ]


def _build_forward_headers(
    protocol: str,
    req_headers: dict[str, str],
    api_key: str | None,
) -> dict[str, str]:
    headers = {"Content-Type": "application/json"}
    if protocol == "anthropic":
        x_api_key = req_headers.get("x-api-key") or api_key
        if x_api_key:
            headers["x-api-key"] = x_api_key
        headers["anthropic-version"] = req_headers.get("anthropic-version") or "2023-06-01"
        if req_headers.get("anthropic-beta"):
            headers["anthropic-beta"] = req_headers["anthropic-beta"]
    else:
        auth = req_headers.get("authorization") or (f"Bearer {api_key}" if api_key else None)
        if auth:
            headers["Authorization"] = auth
        for passthrough in ("openai-organization", "openai-project", "openai-beta"):
            if req_headers.get(passthrough):
                headers[passthrough] = req_headers[passthrough]
    return headers


def _format_protocol_error_payload(protocol: str, status_code: int, payload: Any) -> dict[str, Any]:
    """Ensure injected HTTP error bodies conform to OpenAI or Anthropic error envelopes."""
    if protocol == "anthropic":
        inner = payload.get("error") if isinstance(payload, dict) and isinstance(payload.get("error"), dict) else {}
        msg = str(inner.get("message") or f"Simulated upstream HTTP {status_code} failure (ToxiLLM)")
        etype = "rate_limit_error" if status_code == 429 else ("overloaded_error" if status_code == 529 else "api_error")
        return {"type": "error", "error": {"type": etype, "message": msg}}
    if isinstance(payload, dict):
        return payload
    return {"error": {"message": str(payload), "type": "server_error", "code": str(status_code)}}


def _has_potential_late_tool_semantic_rules(engine: ChaosEngine) -> bool:
    """Return True if any enabled streaming-semantic rule uses ``match_tool`` (may fire only after upstream returns tool_calls)."""
    for rule in engine.scenario.rules:
        if not rule.enabled or not rule.match_tool or rule.probability <= 0.0:
            continue
        if rule.target_stage in ("llm_response", "llm_stream"):
            if engine.registry.get_class(rule.fault_type).metadata.supports_streaming_semantics:
                return True
    return False


async def _parse_json_object(request: Request) -> dict[str, Any] | None:
    try:
        parsed = await request.json()
    except Exception:
        return None
    return parsed if isinstance(parsed, dict) else None


def _check_control_auth(request: Request, control_token: str | None) -> None:
    if not control_token:
        return
    header_tok = request.headers.get("x-toxi-token")
    auth_header = request.headers.get("authorization") or ""
    bearer_tok = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else None
    if header_tok != control_token and bearer_tok != control_token:
        raise HTTPException(status_code=401, detail="Invalid or missing ToxiLLM control token")


def create_app(
    scenario: ChaosScenario,
    *,
    upstream_url: str | None = None,
    api_key: str | None = None,
    upstream_mode: UpstreamMode | None = None,
    cassette_path: str | Path | None = None,
    event_log_path: str | Path | None = None,
    trace_log_path: str | Path | None = None,
    trace_recorder: ToxiTraceRecorder | None = None,
    mcp_upstream_url: str | None = None,
    control_token: str | None = None,
    upstream_timeout: float = 300.0,
    max_events: int = 10_000,
    registry: FaultRegistry | None = None,
    engine: ChaosEngine | None = None,
    mcp_proxy: MCPChaosProxy | None = None,
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    """Create a FastAPI multi-protocol Chaos Proxy wired to ``ChaosEngine``, VCR, and MCP."""
    reg = registry or default_registry
    chaos_engine = engine or ChaosEngine(
        scenario,
        registry=reg,
        event_log_path=event_log_path,
        max_events=max_events,
    )
    if trace_recorder is not None and trace_log_path is not None:
        raise ValueError("Use either trace_recorder or trace_log_path.")
    tracer = trace_recorder or (ToxiTraceRecorder(trace_log_path) if trace_log_path else None)
    cassette = VCRCassette(cassette_path) if cassette_path else None
    effective_mode: UpstreamMode = upstream_mode or (
        "forward" if (upstream_url and chaos_engine.scenario.upstream_mode == "mock") else chaos_engine.scenario.upstream_mode
    )
    active_mcp_proxy = mcp_proxy or MCPChaosProxy(chaos_engine, trace_recorder=tracer, channel="mcp_http")
    effective_timeout = max(1.0, float(upstream_timeout))

    def _build_timeout() -> httpx.Timeout:
        return httpx.Timeout(effective_timeout, connect=min(10.0, effective_timeout))

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        client_kwargs: dict[str, Any] = {"timeout": _build_timeout()}
        if http_transport is not None:
            client_kwargs["transport"] = http_transport
        async with httpx.AsyncClient(**client_kwargs) as shared_client:
            application.state.http_client = shared_client
            try:
                yield
            finally:
                current = application.state.http_client
                if current is not None and current is not shared_client and not current.is_closed:
                    await current.aclose()
                application.state.http_client = None

    app = FastAPI(
        title="ToxiLLM Proxy",
        version=__version__,
        description="Toxiproxy for LLMs & MCP — Multi-protocol Semantic Chaos Proxy & Control Plane",
        lifespan=lifespan,
    )
    app.state.engine = chaos_engine
    app.state.upstream_url = upstream_url.rstrip("/") if upstream_url else None
    app.state.api_key = api_key
    app.state.upstream_mode = effective_mode
    app.state.upstream_timeout = effective_timeout
    app.state.cassette = cassette
    app.state.tracer = tracer
    app.state.mcp_proxy = active_mcp_proxy
    app.state.mcp_upstream_url = mcp_upstream_url.rstrip("/") if mcp_upstream_url else None
    app.state.control_token = control_token
    app.state.http_client = None

    async def _get_http_client() -> httpx.AsyncClient:
        client = app.state.http_client
        if client is not None and not client.is_closed:
            return client
        client_kwargs: dict[str, Any] = {"timeout": _build_timeout()}
        if http_transport is not None:
            client_kwargs["transport"] = http_transport
        client = httpx.AsyncClient(**client_kwargs)
        app.state.http_client = client
        return client

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        retained = len(chaos_engine.list_events())
        return {
            "status": "ok",
            "version": __version__,
            "scenario": chaos_engine.scenario.name,
            "upstream_mode": app.state.upstream_mode,
            "upstream_timeout": app.state.upstream_timeout,
            "active_rules": sum(1 for r in chaos_engine.scenario.rules if r.enabled),
            "total_events": chaos_engine.total_events_recorded,
            "retained_events": retained,
            "max_events": chaos_engine.max_events,
            "cassette_entries": app.state.cassette.count() if app.state.cassette else 0,
        }

    @app.get("/v1/models")
    async def list_models(request: Request) -> Response:
        if app.state.upstream_mode in ("forward", "record") and app.state.upstream_url:
            req_headers = {k.lower(): v for k, v in request.headers.items()}
            client = await _get_http_client()
            resp = await client.get(
                normalize_upstream_url(app.state.upstream_url, "/v1/models"),
                headers=_build_forward_headers("openai_chat", req_headers, app.state.api_key),
            )
            return Response(
                content=resp.content,
                status_code=resp.status_code,
                media_type=resp.headers.get("content-type", "application/json"),
            )
        return JSONResponse(
            content={
                "object": "list",
                "data": [
                    {"id": "gpt-4o-mini-mock", "object": "model", "owned_by": "toxillm"},
                    {"id": "gpt-4o", "object": "model", "owned_by": "toxillm"},
                    {"id": "claude-3-7-sonnet", "object": "model", "owned_by": "toxillm"},
                ],
            }
        )

    # ------------------------------------------------------------------
    # Control Plane (/_toxi/* primary + /_chaos/* backward-compatible)
    # ------------------------------------------------------------------

    async def _ctrl_scenario(request: Request) -> dict[str, Any]:
        _check_control_auth(request, app.state.control_token)
        payload = chaos_engine.scenario.model_dump(mode="json")
        payload["runtime_upstream_mode"] = app.state.upstream_mode
        payload["upstream_timeout"] = app.state.upstream_timeout
        payload["rule_stats"] = chaos_engine.rule_stats()
        payload["total_events_recorded"] = chaos_engine.total_events_recorded
        payload["max_events"] = chaos_engine.max_events
        return payload

    async def _ctrl_events(
        request: Request,
        fault_type: str | None = Query(default=None),
        limit: int | None = Query(default=None, ge=1, le=5000),
    ) -> dict[str, Any]:
        _check_control_auth(request, app.state.control_token)
        events = chaos_engine.list_events(fault_type=fault_type, limit=limit)
        return {
            "count": len(events),
            "total_recorded": chaos_engine.total_events_recorded,
            "max_events": chaos_engine.max_events,
            "events": [e.model_dump(mode="json") for e in events],
        }

    async def _ctrl_upsert_rule(request: Request, rule: FaultRule) -> dict[str, Any]:
        _check_control_auth(request, app.state.control_token)
        try:
            saved = chaos_engine.add_or_replace_rule(rule)
        except (KeyError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"status": "ok", "rule": saved.model_dump(mode="json")}

    async def _ctrl_patch_rule(request: Request, rule_id: str, patch: RulePatch) -> dict[str, Any]:
        _check_control_auth(request, app.state.control_token)
        updated = chaos_engine.set_rule_state(
            rule_id,
            enabled=patch.enabled,
            probability=patch.probability,
        )
        if updated is None:
            raise HTTPException(status_code=404, detail=f"Rule not found: {rule_id}")
        return {"status": "ok", "rule": updated.model_dump(mode="json")}

    async def _ctrl_delete_rule(request: Request, rule_id: str) -> dict[str, Any]:
        _check_control_auth(request, app.state.control_token)
        removed = chaos_engine.remove_rule(rule_id)
        if not removed:
            raise HTTPException(status_code=404, detail=f"Rule not found: {rule_id}")
        return {"status": "ok", "deleted": rule_id}

    async def _ctrl_reset(request: Request, seed: int | None = Query(default=None)) -> dict[str, Any]:
        _check_control_auth(request, app.state.control_token)
        chaos_engine.reset(seed=seed, clear_events=True, reset_counters=True)
        if app.state.cassette is not None:
            app.state.cassette.reset_cursors()
        return {"status": "ok", "seed": chaos_engine.scenario.seed}

    async def _ctrl_clear_events(request: Request) -> dict[str, Any]:
        _check_control_auth(request, app.state.control_token)
        chaos_engine.reset(seed=chaos_engine.scenario.seed, clear_events=True, reset_counters=False)
        return {"status": "ok", "count": 0}

    async def _ctrl_cassette(request: Request) -> dict[str, Any]:
        _check_control_auth(request, app.state.control_token)
        if app.state.cassette is None:
            return {"configured": False, "count": 0, "entries": []}
        return {
            "configured": True,
            "path": str(app.state.cassette.path),
            "count": app.state.cassette.count(),
            "recovered_truncated_lines": app.state.cassette.recovered_truncated_lines,
            "entries": app.state.cassette.summary_rows(),
        }

    async def _ctrl_live_ui() -> HTMLResponse:
        from toxillm.ui import render_live_observer_html

        return HTMLResponse(
            content=render_live_observer_html(
                version=__version__,
                auth_required=bool(app.state.control_token),
            )
        )

    for prefix in ("/_toxi", "/_chaos"):
        app.add_api_route(f"{prefix}/ui", _ctrl_live_ui, methods=["GET"])
        app.add_api_route(f"{prefix}/scenario", _ctrl_scenario, methods=["GET"])
        app.add_api_route(f"{prefix}/events", _ctrl_events, methods=["GET"])
        app.add_api_route(f"{prefix}/events", _ctrl_clear_events, methods=["DELETE"])
        app.add_api_route(f"{prefix}/cassette", _ctrl_cassette, methods=["GET"])
        app.add_api_route(f"{prefix}/rules", _ctrl_upsert_rule, methods=["POST"])
        app.add_api_route(f"{prefix}/rules/{{rule_id}}", _ctrl_patch_rule, methods=["PATCH"])
        app.add_api_route(f"{prefix}/rules/{{rule_id}}", _ctrl_delete_rule, methods=["DELETE"])
        app.add_api_route(f"{prefix}/reset", _ctrl_reset, methods=["POST"])

    # ------------------------------------------------------------------
    # Upstream fetchers (mock / forward / record / replay)
    # ------------------------------------------------------------------

    def _to_normalized(protocol: str, raw_payload: dict[str, Any]) -> dict[str, Any]:
        if protocol == "openai_responses":
            return responses_to_normalized_chat(raw_payload)
        if protocol == "anthropic":
            return anthropic_to_normalized_chat(raw_payload)
        return raw_payload

    def _from_normalized(
        protocol: str,
        chat_payload: dict[str, Any],
        *,
        template: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if protocol == "openai_responses":
            return normalized_chat_to_responses(chat_payload, template=template)
        if protocol == "anthropic":
            return normalized_chat_to_anthropic(chat_payload, template=template)
        return chat_payload

    def _sse_to_normalized(protocol: str, chunks: list[str], model: str) -> dict[str, Any]:
        if protocol == "openai_responses":
            return responses_sse_to_normalized_chat(chunks, default_model=model)
        if protocol == "anthropic":
            return anthropic_sse_to_normalized_chat(chunks, default_model=model)
        return sse_chunks_to_chat_completion(chunks, default_model=model)

    def _normalized_to_sse(protocol: str, chat_payload: dict[str, Any]) -> list[str]:
        if protocol == "openai_responses":
            return responses_to_sse_chunks(normalized_chat_to_responses(chat_payload))
        if protocol == "anthropic":
            return anthropic_to_sse_chunks(normalized_chat_to_anthropic(chat_payload))
        return completion_to_sse_chunks(chat_payload)

    async def _fetch_non_streaming(
        protocol: str,
        body: dict[str, Any],
        req_headers: dict[str, str],
    ) -> tuple[int, dict[str, Any] | bytes, str]:
        mode = app.state.upstream_mode
        fp = compute_request_fingerprint(protocol=protocol, stream=False, body=body)

        if mode == "replay":
            if app.state.cassette is None:
                return 502, {"error": {"message": "VCR replay mode requires cassette_path"}}, "application/json"
            hit = app.state.cassette.replay(fp)
            if hit is None or hit.get("json_body") is None:
                available = app.state.cassette.summary_rows()[:10]
                return (
                    502,
                    {
                        "error": {
                            "message": f"VCR cassette miss for fingerprint={fp} ({protocol}, stream=False)",
                            "available_recordings": available,
                        }
                    },
                    "application/json",
                )
            return int(hit.get("status_code", 200)), hit["json_body"], "application/json"

        if mode == "mock" or not app.state.upstream_url:
            chat_base = generate_mock_chat_completion(body, req_headers, protocol=protocol)
            return 200, _from_normalized(protocol, chat_base), "application/json"

        client = await _get_http_client()
        url = normalize_upstream_url(app.state.upstream_url, _ENDPOINT_PATHS[protocol])
        resp = await client.post(
            url,
            json=body,
            headers=_build_forward_headers(protocol, req_headers, app.state.api_key),
        )
        ctype = resp.headers.get("content-type", "application/json")
        if resp.status_code >= 400:
            try:
                return resp.status_code, resp.json(), "application/json"
            except Exception:
                return resp.status_code, resp.content, ctype

        data = resp.json()
        if mode == "record" and app.state.cassette is not None:
            app.state.cassette.record(
                fingerprint=fp,
                protocol=protocol,
                stream=False,
                model=str(body.get("model") or ""),
                status_code=resp.status_code,
                json_body=data,
            )
        return resp.status_code, data, "application/json"

    async def _fetch_buffered_sse(
        protocol: str,
        body: dict[str, Any],
        req_headers: dict[str, str],
    ) -> tuple[int, list[str] | dict[str, Any] | bytes, str]:
        mode = app.state.upstream_mode
        fp = compute_request_fingerprint(protocol=protocol, stream=True, body=body)

        if mode == "replay":
            if app.state.cassette is None:
                return 502, {"error": {"message": "VCR replay mode requires cassette_path"}}, "application/json"
            hit = app.state.cassette.replay(fp)
            if hit is None or not hit.get("sse_chunks"):
                available = app.state.cassette.summary_rows()[:10]
                return (
                    502,
                    {
                        "error": {
                            "message": f"VCR cassette miss for fingerprint={fp} ({protocol}, stream=True)",
                            "available_recordings": available,
                        }
                    },
                    "application/json",
                )
            return int(hit.get("status_code", 200)), list(hit["sse_chunks"]), "text/event-stream"

        if mode == "mock" or not app.state.upstream_url:
            chat_base = generate_mock_chat_completion(body, req_headers, protocol=protocol)
            return 200, _normalized_to_sse(protocol, chat_base), "text/event-stream"

        client = await _get_http_client()
        url = normalize_upstream_url(app.state.upstream_url, _ENDPOINT_PATHS[protocol])
        chunks: list[str] = []
        async with client.stream(
            "POST",
            url,
            json=body,
            headers=_build_forward_headers(protocol, req_headers, app.state.api_key),
        ) as resp:
            if resp.status_code >= 400:
                raw_err = await resp.aread()
                ctype = resp.headers.get("content-type", "application/json")
                try:
                    return resp.status_code, json.loads(raw_err.decode("utf-8")), "application/json"
                except Exception:
                    return resp.status_code, raw_err, ctype

            pending_event: str | None = None
            async for line in resp.aiter_lines():
                if not line:
                    continue
                if line.startswith("event:"):
                    pending_event = line
                elif line.startswith("data:"):
                    frame = f"{pending_event}\n{line}\n\n" if pending_event else f"{line}\n\n"
                    pending_event = None
                    chunks.append(frame)

        if mode == "record" and app.state.cassette is not None:
            app.state.cassette.record(
                fingerprint=fp,
                protocol=protocol,
                stream=True,
                model=str(body.get("model") or ""),
                status_code=200,
                sse_chunks=chunks,
            )
        return 200, chunks, "text/event-stream"

    # ------------------------------------------------------------------
    # Unified LLM handler across Chat / Responses / Anthropic
    # ------------------------------------------------------------------

    async def _handle_llm_request(request: Request, protocol: str) -> Response:
        request_id = f"req_{uuid4().hex[:12]}"
        body = await _parse_json_object(request)
        if body is None:
            return JSONResponse(
                status_code=400,
                content=_format_protocol_error_payload(protocol, 400, {"error": {"message": "Request body must be a valid JSON object"}}),
            )
        req_headers = {k.lower(): v for k, v in request.headers.items()}
        is_stream = bool(body.get("stream", False))
        model = str(body.get("model") or "")
        prompt_text = extract_prompt_text(body, protocol=protocol)
        tool_names = extract_tool_names(body, protocol=protocol)
        channel = _channel_for(protocol, is_stream)

        ctx = MatchContext(
            stage="llm_stream" if is_stream else "llm_response",
            model=model,
            headers=req_headers,
            tool_name=tool_names[0] if tool_names else "",
            tool_names=tuple(tool_names),
            prompt_text=prompt_text,
            include_semantic_response_rules=is_stream,
        )
        matched_rules = chaos_engine.select_rules(ctx)
        applied_fault_labels: list[str] = []
        request_events: list[InjectionEvent] = []

        # Step 1: HTTP transport pre-check (429 / 503 / non-streaming latency)
        for rule in matched_rules:
            fault = chaos_engine.registry.get_instance(rule.fault_type)
            outcome = fault.apply_http_transport(body, rule, chaos_engine.rng)
            if not outcome.applied:
                continue
            if outcome.delay_ms > 0:
                await asyncio.sleep(outcome.delay_ms / 1000.0)
            evt = chaos_engine.record_event(
                InjectionEvent(
                    request_id=request_id,
                    channel=channel,
                    rule_id=rule.id,
                    fault_type=rule.fault_type,
                    applied=True,
                    summary=outcome.summary,
                    before_excerpt=outcome.before_excerpt,
                    after_excerpt=outcome.after_excerpt,
                    metadata={"protocol": protocol, **outcome.metadata},
                )
            )
            request_events.append(evt)
            applied_fault_labels.append(f"{rule.id}:{rule.fault_type}")
            if outcome.http_status is not None:
                resp_headers = {
                    **outcome.http_headers,
                    "X-Toxi-Request-Id": request_id,
                    "X-Chaos-Request-Id": request_id,
                    "X-Toxi-Injected": "true",
                    "X-Chaos-Injected": "true",
                    "X-Toxi-Faults": ",".join(applied_fault_labels),
                    "X-Chaos-Faults": ",".join(applied_fault_labels),
                }
                return JSONResponse(
                    status_code=outcome.http_status,
                    content=_format_protocol_error_payload(protocol, outcome.http_status, outcome.payload),
                    headers=resp_headers,
                )

        # Split rules into semantic vs stream-transport
        semantic_rules = [
            r for r in matched_rules if chaos_engine.registry.get_class(r.fault_type).metadata.supports_streaming_semantics
        ]
        stream_transport_rules = [
            r for r in matched_rules if not chaos_engine.registry.get_class(r.fault_type).metadata.supports_streaming_semantics
        ]

        # Step 2A: Streaming SSE path
        if is_stream:
            # Fast true-streaming pass-through when forwarding live upstream with NO semantic rewrite,
            # NO potential late tool_calls semantic rules, and NO trace recorder active
            if (
                app.state.upstream_mode == "forward"
                and app.state.upstream_url
                and not semantic_rules
                and not _has_potential_late_tool_semantic_rules(chaos_engine)
                and app.state.tracer is None
            ):
                truncate_after: int | None = None
                corrupt_tail = False
                init_delay_ms = 0
                per_chunk_delay_ms = 0
                for rule in stream_transport_rules:
                    if rule.fault_type == "stream_sabotage":
                        rmode = rule.params.get("mode", "truncate_sse")
                        if rmode == "truncate_sse":
                            truncate_after = int(rule.params.get("truncate_after_chunks", 3))
                            corrupt_tail = bool(rule.params.get("corrupt_tail", False))
                            init_delay_ms += int(rule.params.get("delay_ms", 0))
                            per_chunk_delay_ms += int(rule.params.get("chunk_delay_ms", 0))
                            evt = chaos_engine.record_event(
                                InjectionEvent(
                                    request_id=request_id,
                                    channel=channel,
                                    rule_id=rule.id,
                                    fault_type=rule.fault_type,
                                    applied=True,
                                    summary=f"stream_sabotage live-truncated upstream SSE after {truncate_after} chunks",
                                    before_excerpt="live upstream SSE stream",
                                    after_excerpt=f"abruptly closed after {truncate_after} frames",
                                    metadata={"mode": rmode, "truncate_after_chunks": truncate_after, "live_passthrough": True},
                                )
                            )
                            applied_fault_labels.append(f"{rule.id}:{rule.fault_type}")
                        elif rmode == "latency_spike":
                            d_ms = int(rule.params.get("delay_ms", 60))
                            init_delay_ms += d_ms
                            per_chunk_delay_ms += int(rule.params.get("chunk_delay_ms", 0))
                            chaos_engine.record_event(
                                InjectionEvent(
                                    request_id=request_id,
                                    channel=channel,
                                    rule_id=rule.id,
                                    fault_type=rule.fault_type,
                                    applied=True,
                                    summary=f"stream_sabotage live SSE latency (+{d_ms}ms)",
                                    before_excerpt="live upstream SSE",
                                    after_excerpt=f"+{d_ms}ms delay",
                                    metadata={"mode": rmode, "delay_ms": d_ms, "live_passthrough": True},
                                )
                            )
                            applied_fault_labels.append(f"{rule.id}:{rule.fault_type}")

                client = await _get_http_client()
                url = normalize_upstream_url(app.state.upstream_url, _ENDPOINT_PATHS[protocol])
                upstream_cm = client.stream(
                    "POST",
                    url,
                    json=body,
                    headers=_build_forward_headers(protocol, req_headers, app.state.api_key),
                )
                upstream_resp = await upstream_cm.__aenter__()
                if upstream_resp.status_code >= 400:
                    raw_err = await upstream_resp.aread()
                    ctype = upstream_resp.headers.get("content-type", "application/json")
                    status = upstream_resp.status_code
                    await upstream_cm.__aexit__(None, None, None)
                    return Response(content=raw_err, status_code=status, media_type=ctype)

                async def _live_stream_generator() -> AsyncIterator[bytes]:
                    sent = 0
                    pending_event: str | None = None
                    try:
                        if init_delay_ms > 0:
                            await asyncio.sleep(init_delay_ms / 1000.0)
                        async for line in upstream_resp.aiter_lines():
                            if not line:
                                continue
                            if line.startswith("event:"):
                                pending_event = line
                                continue
                            frame = f"{pending_event}\n{line}\n\n" if pending_event else f"{line}\n\n"
                            pending_event = None
                            if truncate_after is not None and _is_terminal_line(frame):
                                break
                            if per_chunk_delay_ms > 0:
                                await asyncio.sleep(per_chunk_delay_ms / 1000.0)
                            yield frame.encode("utf-8")
                            sent += 1
                            if truncate_after is not None and sent >= truncate_after:
                                if corrupt_tail:
                                    yield b'data: {"choices":[{"delta":{"content":"{\\"status\\":\\"approv'
                                break
                    finally:
                        await upstream_cm.__aexit__(None, None, None)

                return StreamingResponse(
                    _live_stream_generator(),
                    media_type="text/event-stream",
                    headers={
                        "Cache-Control": "no-cache",
                        "X-Toxi-Request-Id": request_id,
                        "X-Chaos-Request-Id": request_id,
                        "X-Toxi-Injected": "true" if applied_fault_labels else "false",
                        "X-Chaos-Injected": "true" if applied_fault_labels else "false",
                        "X-Toxi-Faults": ",".join(applied_fault_labels),
                        "X-Chaos-Faults": ",".join(applied_fault_labels),
                    },
                )

            # Semantic stream rewrite / mock / VCR record-replay path
            status, fetched, ctype = await _fetch_buffered_sse(protocol, body, req_headers)
            if status >= 400 or not isinstance(fetched, list):
                if isinstance(fetched, dict):
                    return JSONResponse(status_code=status, content=fetched)
                return Response(content=fetched if isinstance(fetched, bytes) else b"", status_code=status, media_type=ctype)

            sse_chunks: list[str] = fetched
            normalized_chat: dict[str, Any] | None = None

            # Reassemble & check if semantic faults (or returned tool_calls rules) apply
            has_late_tool_rules = _has_potential_late_tool_semantic_rules(chaos_engine)
            if semantic_rules or app.state.tracer is not None or has_late_tool_rules:
                normalized_chat = _sse_to_normalized(protocol, sse_chunks, model=model)
                returned_tools = _extract_returned_tools(normalized_chat)
                if returned_tools:
                    extra_ctx = MatchContext(
                        stage="llm_stream",
                        model=model,
                        headers=req_headers,
                        tool_name=returned_tools[0],
                        tool_names=tuple(returned_tools),
                        prompt_text=prompt_text,
                        include_semantic_response_rules=True,
                    )
                    seen_ids = {r.id for r in semantic_rules}
                    for rule in chaos_engine.select_rules(
                        extra_ctx,
                        exclude_rule_ids=seen_ids,
                        only_tool_rules=True,
                    ):
                        if (
                            rule.id not in seen_ids
                            and chaos_engine.registry.get_class(rule.fault_type).metadata.supports_streaming_semantics
                        ):
                            semantic_rules.append(rule)

            semantic_mutated = False
            if semantic_rules and normalized_chat is not None:
                for rule in semantic_rules:
                    fault = chaos_engine.registry.get_instance(rule.fault_type)
                    outcome = fault.apply_chat_response(normalized_chat, rule, chaos_engine.rng)
                    if outcome.applied and outcome.payload is not None:
                        normalized_chat = outcome.payload
                        semantic_mutated = True
                        applied_fault_labels.append(f"{rule.id}:{rule.fault_type}")
                        evt = chaos_engine.record_event(
                            InjectionEvent(
                                request_id=request_id,
                                channel=channel,
                                rule_id=rule.id,
                                fault_type=rule.fault_type,
                                applied=True,
                                summary=f"[stream] {outcome.summary}",
                                before_excerpt=outcome.before_excerpt,
                                after_excerpt=outcome.after_excerpt,
                                metadata={"protocol": protocol, "stream_semantic_rewrite": True, **outcome.metadata},
                            )
                        )
                        request_events.append(evt)

            if semantic_mutated and normalized_chat is not None:
                sse_chunks = _normalized_to_sse(protocol, normalized_chat)

            stream_delay_ms = 0
            chunk_delay_ms = 0
            for rule in stream_transport_rules:
                fault = chaos_engine.registry.get_instance(rule.fault_type)
                outcome = fault.apply_sse_stream(sse_chunks, rule, chaos_engine.rng)
                if outcome.applied and outcome.sse_chunks is not None:
                    sse_chunks = outcome.sse_chunks
                    stream_delay_ms += outcome.delay_ms
                    chunk_delay_ms += outcome.chunk_delay_ms
                    applied_fault_labels.append(f"{rule.id}:{rule.fault_type}")
                    evt = chaos_engine.record_event(
                        InjectionEvent(
                            request_id=request_id,
                            channel=channel,
                            rule_id=rule.id,
                            fault_type=rule.fault_type,
                            applied=True,
                            summary=outcome.summary,
                            before_excerpt=outcome.before_excerpt,
                            after_excerpt=outcome.after_excerpt,
                            metadata={"protocol": protocol, **outcome.metadata},
                        )
                    )
                    request_events.append(evt)

            if app.state.tracer is not None:
                final_norm = _sse_to_normalized(protocol, sse_chunks, model=model)
                app.state.tracer.record_llm_exchange(
                    prompt_text=prompt_text,
                    normalized_response=final_norm,
                    request_id=request_id,
                    protocol=protocol,
                    events=request_events,
                )

            async def _stream_generator() -> AsyncIterator[bytes]:
                if stream_delay_ms > 0:
                    await asyncio.sleep(stream_delay_ms / 1000.0)
                for frame in sse_chunks:
                    if chunk_delay_ms > 0:
                        await asyncio.sleep(chunk_delay_ms / 1000.0)
                    yield frame.encode("utf-8")

            return StreamingResponse(
                _stream_generator(),
                media_type="text/event-stream",
                headers={
                    "Cache-Control": "no-cache",
                    "X-Toxi-Request-Id": request_id,
                    "X-Chaos-Request-Id": request_id,
                    "X-Toxi-Injected": "true" if applied_fault_labels else "false",
                    "X-Chaos-Injected": "true" if applied_fault_labels else "false",
                    "X-Toxi-Faults": ",".join(applied_fault_labels),
                    "X-Chaos-Faults": ",".join(applied_fault_labels),
                },
            )

        # Step 2B: Non-streaming JSON path
        status, raw_payload, ctype = await _fetch_non_streaming(protocol, body, req_headers)
        if status >= 400 or not isinstance(raw_payload, dict):
            if isinstance(raw_payload, dict):
                return JSONResponse(status_code=status, content=raw_payload)
            return Response(content=raw_payload if isinstance(raw_payload, bytes) else b"", status_code=status, media_type=ctype)

        normalized = _to_normalized(protocol, raw_payload)
        returned_tools = _extract_returned_tools(normalized)
        if returned_tools:
            extra_ctx = MatchContext(
                stage="llm_response",
                model=model,
                headers=req_headers,
                tool_name=returned_tools[0],
                tool_names=tuple(returned_tools),
                prompt_text=prompt_text,
            )
            seen_ids = {r.id for r in matched_rules}
            for rule in chaos_engine.select_rules(
                extra_ctx,
                exclude_rule_ids=seen_ids,
                only_tool_rules=True,
            ):
                if rule.id not in seen_ids:
                    matched_rules.append(rule)

        mutated = False
        for rule in matched_rules:
            fault = chaos_engine.registry.get_instance(rule.fault_type)
            outcome = fault.apply_chat_response(normalized, rule, chaos_engine.rng)
            if outcome.applied and outcome.payload is not None:
                normalized = outcome.payload
                mutated = True
                applied_fault_labels.append(f"{rule.id}:{rule.fault_type}")
                evt = chaos_engine.record_event(
                    InjectionEvent(
                        request_id=request_id,
                        channel=channel,
                        rule_id=rule.id,
                        fault_type=rule.fault_type,
                        applied=True,
                        summary=outcome.summary,
                        before_excerpt=outcome.before_excerpt,
                        after_excerpt=outcome.after_excerpt,
                        metadata={"protocol": protocol, **outcome.metadata},
                    )
                )
                request_events.append(evt)

        final_payload = _from_normalized(protocol, normalized, template=raw_payload) if mutated else raw_payload

        if app.state.tracer is not None:
            app.state.tracer.record_llm_exchange(
                prompt_text=prompt_text,
                normalized_response=normalized,
                request_id=request_id,
                protocol=protocol,
                events=request_events,
            )

        return JSONResponse(
            content=final_payload,
            headers={
                "X-Toxi-Request-Id": request_id,
                "X-Chaos-Request-Id": request_id,
                "X-Toxi-Injected": "true" if applied_fault_labels else "false",
                "X-Chaos-Injected": "true" if applied_fault_labels else "false",
                "X-Toxi-Faults": ",".join(applied_fault_labels),
                "X-Chaos-Faults": ",".join(applied_fault_labels),
            },
        )

    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request) -> Response:
        return await _handle_llm_request(request, "openai_chat")

    @app.post("/v1/responses")
    async def openai_responses(request: Request) -> Response:
        return await _handle_llm_request(request, "openai_responses")

    @app.post("/v1/messages")
    async def anthropic_messages(request: Request) -> Response:
        return await _handle_llm_request(request, "anthropic")

    # ------------------------------------------------------------------
    # Streamable HTTP MCP Chaos Proxy (POST / GET / DELETE /mcp)
    # ------------------------------------------------------------------

    @app.post("/mcp")
    async def mcp_streamable_http(request: Request) -> Response:
        req_headers = {k.lower(): v for k, v in request.headers.items()}
        rpc_req = await _parse_json_object(request)
        if rpc_req is None:
            return JSONResponse(
                status_code=400,
                content={"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error: invalid JSON object"}},
            )
        is_notification = rpc_req.get("id") is None and "method" in rpc_req
        mutated_req, req_events, ctx_meta = app.state.mcp_proxy.apply_request_faults(
            rpc_req,
            headers=req_headers,
        )

        resp_headers: dict[str, str] = {}
        if app.state.mcp_upstream_url:
            fwd_headers = {
                "Content-Type": "application/json",
                "Accept": req_headers.get("accept", "application/json, text/event-stream"),
            }
            for hk in ("mcp-session-id", "mcp-protocol-version", "authorization"):
                if req_headers.get(hk):
                    fwd_headers[hk] = req_headers[hk]

            client = await _get_http_client()
            up_resp = await client.post(app.state.mcp_upstream_url, json=mutated_req, headers=fwd_headers)
            if up_resp.headers.get("mcp-session-id"):
                resp_headers["Mcp-Session-Id"] = up_resp.headers["mcp-session-id"]
            if up_resp.status_code in (202, 204) or not up_resp.content.strip():
                return Response(content=b"", status_code=up_resp.status_code, headers=resp_headers)
            if up_resp.status_code >= 400:
                return Response(
                    content=up_resp.content,
                    status_code=up_resp.status_code,
                    media_type=up_resp.headers.get("content-type", "application/json"),
                    headers=resp_headers,
                )

            ctype = up_resp.headers.get("content-type", "application/json")
            if "text/event-stream" in ctype:
                out_frames: list[str] = []
                resp_events: list[InjectionEvent] = []
                for line in up_resp.text.splitlines():
                    s = line.strip()
                    if s.startswith("data:"):
                        try:
                            frame_obj = json.loads(s[5:].strip())
                        except json.JSONDecodeError:
                            out_frames.append(f"{line}\n\n")
                            continue
                        if isinstance(frame_obj, dict) and ("result" in frame_obj or "error" in frame_obj):
                            frame_obj, evts = app.state.mcp_proxy.apply_response_faults(frame_obj, ctx_meta)
                            resp_events.extend(evts)
                        out_frames.append(f"data: {json.dumps(frame_obj, ensure_ascii=False)}\n\n")
                all_evts = req_events + resp_events
                resp_headers["X-Toxi-Injected"] = "true" if all_evts else "false"
                resp_headers["X-Toxi-Faults"] = ",".join(f"{e.rule_id}:{e.fault_type}" for e in all_evts)
                return Response(content="".join(out_frames).encode("utf-8"), media_type="text/event-stream", headers=resp_headers)

            rpc_resp = up_resp.json()
        else:
            if is_notification:
                return Response(content=b"", status_code=202, headers=resp_headers)
            rpc_resp = app.state.mcp_proxy._dispatch_local(mutated_req)
            if rpc_resp is None:
                return Response(content=b"", status_code=202, headers=resp_headers)
            if mutated_req.get("method") == "initialize":
                resp_headers["Mcp-Session-Id"] = req_headers.get("mcp-session-id") or f"toxi-mcp-{uuid4().hex[:12]}"

        mutated_resp, resp_events = app.state.mcp_proxy.apply_response_faults(rpc_resp, ctx_meta)
        all_evts = req_events + resp_events
        resp_headers["X-Toxi-Injected"] = "true" if all_evts else "false"
        resp_headers["X-Toxi-Faults"] = ",".join(f"{e.rule_id}:{e.fault_type}" for e in all_evts)
        return JSONResponse(content=mutated_resp, headers=resp_headers)

    @app.delete("/mcp")
    async def mcp_streamable_delete(request: Request) -> Response:
        req_headers = {k.lower(): v for k, v in request.headers.items()}
        if app.state.mcp_upstream_url:
            fwd_headers = {}
            for hk in ("mcp-session-id", "mcp-protocol-version", "authorization"):
                if req_headers.get(hk):
                    fwd_headers[hk] = req_headers[hk]
            client = await _get_http_client()
            up_resp = await client.delete(app.state.mcp_upstream_url, headers=fwd_headers)
            return Response(content=up_resp.content, status_code=up_resp.status_code)
        return Response(content=b"", status_code=204)

    @app.get("/mcp")
    async def mcp_streamable_get(request: Request) -> Response:
        if not app.state.mcp_upstream_url:
            return Response(content=b"", status_code=405, headers={"Allow": "POST, DELETE"})
        req_headers = {k.lower(): v for k, v in request.headers.items()}
        fwd_headers = {"Accept": req_headers.get("accept", "text/event-stream")}
        for hk in ("mcp-session-id", "mcp-protocol-version", "authorization", "last-event-id"):
            if req_headers.get(hk):
                fwd_headers[hk] = req_headers[hk]
        client = await _get_http_client()
        up_resp = await client.get(app.state.mcp_upstream_url, headers=fwd_headers)
        return Response(
            content=up_resp.content,
            status_code=up_resp.status_code,
            media_type=up_resp.headers.get("content-type", "text/event-stream"),
        )

    return app
