"""FastAPI multi-protocol Chaos Proxy (OpenAI Chat/Responses, Anthropic Messages, Google Gemini, Streamable HTTP MCP)."""

from __future__ import annotations

import asyncio
import hmac
import inspect
import json
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from uuid import uuid4

import httpx
from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse

from toxillm.cassette import VCRCassette, compute_request_fingerprint
from toxillm.faults import FaultRegistry, default_registry
from toxillm.mcp_chaos import MCPChaosProxy
from toxillm.models import ChannelType, ChaosScenario, FaultRule, InjectionEvent, RulePatch, UpstreamMode
from toxillm.protocols import (
    SSELineParser,
    anthropic_sse_to_normalized_chat,
    anthropic_to_normalized_chat,
    anthropic_to_sse_chunks,
    completion_to_sse_chunks,
    corrupt_tail_frame,
    dangling_tool_call_sse_frames,
    extract_prompt_text,
    extract_system_prompt,
    extract_tool_names,
    gemini_sse_to_normalized_chat,
    gemini_to_normalized_chat,
    gemini_to_sse_chunks,
    generate_mock_chat_completion,
    ghost_empty_sse_frames,
    normalize_upstream_url,
    normalized_chat_to_anthropic,
    normalized_chat_to_gemini,
    normalized_chat_to_responses,
    protocol_error_sse_frame,
    responses_sse_to_normalized_chat,
    responses_to_normalized_chat,
    responses_to_sse_chunks,
    sse_chunks_to_chat_completion,
)
from toxillm.redaction import (
    owasp_for_fault,
    redact_payload,
    redact_text,
    safe_display_filename,
    validate_safe_regex,
)
from toxillm.scenario import ChaosEngine, MatchContext
from toxillm.trace_recorder import ToxiTraceRecorder

logger = logging.getLogger("toxillm.proxy")

__version__ = "3.0.0"

DEFAULT_MAX_BODY_BYTES = 10 * 1024 * 1024  # 10 MiB

_ENDPOINT_PATHS = {
    "openai_chat": "/v1/chat/completions",
    "openai_responses": "/v1/responses",
    "anthropic": "/v1/messages",
}

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_TRUSTED_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "testserver"})
_REDIRECT_BLOCKED_MSG = (
    "Upstream returned HTTP 3xx redirect (redirects are disabled for SSRF protection)"
)

_UI_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'"
    ),
}

_LEGACY_OPENAI_CORRUPT_TAIL = 'data: {"choices":[{"delta":{"content":"{\\"status\\":\\"approv'


def _validate_upstream_url(url: str | None, *, label: str) -> str | None:
    """Validate that configured upstream URLs strictly use ``http`` or ``https`` schemes."""
    if url is None:
        return None
    cleaned = url.strip()
    if not cleaned:
        return None
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise ValueError(
            f"Invalid {label}: only http:// and https:// URLs with a valid host are allowed, got {url!r}"
        )
    return cleaned.rstrip("/")


def _channel_for(protocol: str, is_stream: bool) -> ChannelType:
    if protocol == "anthropic":
        return "anthropic_sse" if is_stream else "anthropic_http"
    if protocol == "gemini":
        return "gemini_sse" if is_stream else "gemini_http"
    if protocol == "openai_responses":
        return "openai_responses"
    return "openai_sse" if is_stream else "openai_http"


def _is_terminal_line(frame: str, protocol: str = "openai_chat") -> bool:
    if (
        "[DONE]" in frame
        or "message_stop" in frame
        or "response.completed" in frame
    ):
        return True
    if protocol == "gemini" and '"finishReason"' in frame:
        compact = frame.replace(" ", "")
        if '"finishReason":null' not in compact:
            return True
    return False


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
    *,
    gemini_query_key: str | None = None,
) -> dict[str, str]:
    headers = {"Content-Type": "application/json"}
    if protocol == "anthropic":
        x_api_key = req_headers.get("x-api-key") or api_key
        if x_api_key:
            headers["x-api-key"] = x_api_key
        headers["anthropic-version"] = req_headers.get("anthropic-version") or "2023-06-01"
        if req_headers.get("anthropic-beta"):
            headers["anthropic-beta"] = req_headers["anthropic-beta"]
    elif protocol == "gemini":
        g_key = req_headers.get("x-goog-api-key") or gemini_query_key or api_key
        if g_key:
            headers["x-goog-api-key"] = g_key
        if req_headers.get("x-goog-api-client"):
            headers["x-goog-api-client"] = req_headers["x-goog-api-client"]
    else:
        auth = req_headers.get("authorization") or (f"Bearer {api_key}" if api_key else None)
        if auth:
            headers["Authorization"] = auth
        for passthrough in ("openai-organization", "openai-project", "openai-beta"):
            if req_headers.get(passthrough):
                headers[passthrough] = req_headers[passthrough]
    return headers


def _build_upstream_endpoint(
    base_url: str,
    protocol: str,
    *,
    gemini_model: str = "",
    is_stream: bool = False,
) -> str:
    if protocol == "gemini":
        action = "streamGenerateContent" if is_stream else "generateContent"
        url = normalize_upstream_url(base_url, f"/v1beta/models/{gemini_model}:{action}")
        return f"{url}?alt=sse" if is_stream else url
    return normalize_upstream_url(base_url, _ENDPOINT_PATHS[protocol])


def _format_protocol_error_payload(protocol: str, status_code: int, payload: Any) -> dict[str, Any]:
    """Ensure HTTP error bodies conform to OpenAI, Anthropic, or Gemini error envelopes."""
    if protocol == "anthropic":
        inner = payload.get("error") if isinstance(payload, dict) and isinstance(payload.get("error"), dict) else {}
        msg = str(
            inner.get("message")
            or (payload if isinstance(payload, str) else f"Simulated upstream HTTP {status_code} failure (ToxiLLM)")
        )
        etype = (
            "rate_limit_error"
            if status_code == 429
            else ("overloaded_error" if status_code in (503, 529) else ("invalid_request_error" if status_code in (400, 413) else "api_error"))
        )
        return {"type": "error", "error": {"type": etype, "message": msg}}
    if protocol == "gemini":
        inner = payload.get("error") if isinstance(payload, dict) and isinstance(payload.get("error"), dict) else {}
        msg = str(
            inner.get("message")
            or (payload if isinstance(payload, str) else f"Upstream HTTP {status_code} failure (ToxiLLM)")
        )
        status_map = {
            400: "INVALID_ARGUMENT",
            401: "UNAUTHENTICATED",
            403: "PERMISSION_DENIED",
            404: "NOT_FOUND",
            413: "INVALID_ARGUMENT",
            429: "RESOURCE_EXHAUSTED",
            502: "UNAVAILABLE",
            503: "UNAVAILABLE",
            504: "DEADLINE_EXCEEDED",
        }
        return {
            "error": {
                "code": int(status_code),
                "message": msg,
                "status": status_map.get(int(status_code), "INTERNAL"),
            }
        }
    if isinstance(payload, dict):
        return payload
    err_type = (
        "invalid_request_error"
        if status_code in (400, 413)
        else ("timeout_error" if status_code == 504 else "server_error")
    )
    return {"error": {"message": str(payload), "type": err_type, "code": str(status_code)}}


def _has_potential_late_tool_semantic_rules(engine: ChaosEngine) -> bool:
    """Return True if any enabled streaming-semantic rule uses ``match_tool``."""
    for rule in engine.scenario.rules:
        if not rule.enabled or not rule.match_tool or rule.probability <= 0.0:
            continue
        if rule.target_stage in ("llm_response", "llm_stream"):
            if engine.registry.get_class(rule.fault_type).metadata.supports_streaming_semantics:
                return True
    return False


async def _read_limited_json(request: Request, max_bytes: int) -> tuple[Any | None, int | None]:
    """Read and JSON-parse a request body while strictly enforcing ``max_bytes``."""
    cl_raw = request.headers.get("content-length")
    if cl_raw:
        try:
            if int(cl_raw) > max_bytes:
                return None, 413
        except ValueError:
            pass

    buf = bytearray()
    async for chunk in request.stream():
        if not chunk:
            continue
        buf.extend(chunk)
        if len(buf) > max_bytes:
            return None, 413

    try:
        parsed = json.loads(buf.decode("utf-8"))
    except Exception:
        return None, 400
    return parsed, None


def _check_control_auth(request: Request, control_token: str | None) -> None:
    """Validate control-plane authentication using constant-time digest comparison."""
    if not control_token:
        return
    header_tok = request.headers.get("x-toxi-token") or ""
    auth_header = request.headers.get("authorization") or ""
    bearer_tok = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""
    header_ok = bool(header_tok) and hmac.compare_digest(header_tok, control_token)
    bearer_ok = bool(bearer_tok) and hmac.compare_digest(bearer_tok, control_token)
    if not (header_ok or bearer_ok):
        raise HTTPException(status_code=401, detail="Invalid or missing ToxiLLM control token")


def _parse_host_header(request: Request) -> tuple[str, int | None]:
    host_raw = (request.headers.get("host") or "").strip()
    if not host_raw:
        return "", None
    parsed = urlparse(f"http://{host_raw}")
    req_host = (parsed.hostname or "").lower()
    try:
        req_port = parsed.port
    except ValueError as exc:
        raise HTTPException(status_code=403, detail="Invalid Host header") from exc
    return req_host, req_port


def _check_control_host(request: Request, control_token: str | None) -> None:
    """Block DNS-rebinding Host headers when the control plane is unauthenticated."""
    if control_token:
        return
    req_host, _ = _parse_host_header(request)
    if req_host not in _TRUSTED_LOCAL_HOSTS:
        raise HTTPException(
            status_code=403,
            detail=f"Untrusted Host header blocked on unauthenticated control plane: host={req_host!r}",
        )


def _check_control_csrf(request: Request, control_token: str | None = None) -> None:
    """Block cross-site browser CSRF and DNS-rebinding mutations on control-plane routes."""
    sec_fetch = (request.headers.get("sec-fetch-site") or "").strip().lower()
    if sec_fetch == "cross-site":
        raise HTTPException(status_code=403, detail="Cross-site control-plane request blocked (CSRF guard)")

    req_host, req_port = _parse_host_header(request)
    if not control_token and req_host not in _TRUSTED_LOCAL_HOSTS:
        raise HTTPException(
            status_code=403,
            detail=f"Untrusted Host header blocked on unauthenticated control plane: host={req_host!r}",
        )

    origin = (request.headers.get("origin") or "").strip()
    if not origin:
        return
    if origin.lower() == "null":
        raise HTTPException(status_code=403, detail="Null origin control-plane request blocked (CSRF guard)")
    try:
        origin_parsed = urlparse(origin)
        origin_host = (origin_parsed.hostname or "").lower()
        origin_port = origin_parsed.port
    except ValueError as exc:
        raise HTTPException(status_code=403, detail="Invalid Origin header") from exc
    if not origin_host:
        raise HTTPException(status_code=403, detail="Invalid Origin header")

    if not control_token and origin_host not in _TRUSTED_LOCAL_HOSTS:
        raise HTTPException(
            status_code=403,
            detail=f"Untrusted Origin header blocked on unauthenticated control plane: origin={origin_host!r}",
        )

    default_port = 443 if origin_parsed.scheme.lower() == "https" else 80
    origin_eff_port = origin_port if origin_port is not None else default_port
    req_eff_port = req_port if req_port is not None else default_port
    if origin_eff_port != req_eff_port:
        raise HTTPException(
            status_code=403,
            detail=f"Origin port mismatch blocked on control plane: origin={origin!r}, host={req_host!r}",
        )

    if origin_host == req_host:
        return
    if origin_host in _LOOPBACK_HOSTS and req_host in _LOOPBACK_HOSTS:
        return
    raise HTTPException(
        status_code=403,
        detail=f"Origin mismatch blocked on control plane: origin={origin_host!r}, host={req_host!r}",
    )


def _strip_internal_envelope(payload: dict[str, Any]) -> dict[str, Any]:
    if "_protocol_envelope" not in payload:
        return payload
    cleaned = dict(payload)
    cleaned.pop("_protocol_envelope", None)
    return cleaned


def _count_non_comment_frames(frames: list[str]) -> int:
    count = 0
    for f in frames:
        stripped = f.lstrip()
        if stripped and not stripped.startswith(":"):
            count += 1
    return count


def _invoke_sse_fault(
    fault: Any,
    chunks: list[str],
    rule: FaultRule,
    rng: Any,
    protocol: str,
) -> Any:
    """Invoke ``fault.apply_sse_stream`` passing ``protocol`` with graceful fallback for 3rd-party plugins."""
    try:
        return fault.apply_sse_stream(chunks, rule, rng, protocol=protocol)
    except TypeError:
        return fault.apply_sse_stream(chunks, rule, rng)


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
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    redact: bool = True,
    registry: FaultRegistry | None = None,
    engine: ChaosEngine | None = None,
    mcp_proxy: MCPChaosProxy | None = None,
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    """Create a FastAPI multi-protocol Chaos Proxy wired to ``ChaosEngine``, VCR, Trace, and MCP."""
    validated_upstream = _validate_upstream_url(upstream_url, label="upstream_url")
    validated_mcp_upstream = _validate_upstream_url(mcp_upstream_url, label="mcp_upstream_url")

    reg = registry or default_registry
    redact_enabled = bool(redact)
    if engine is not None:
        chaos_engine = engine
    else:
        try:
            chaos_engine = ChaosEngine(
                scenario,
                registry=reg,
                event_log_path=event_log_path,
                max_events=max_events,
                redact=redact_enabled,
            )
        except TypeError:
            chaos_engine = ChaosEngine(
                scenario,
                registry=reg,
                event_log_path=event_log_path,
                max_events=max_events,
            )
    if trace_recorder is not None and trace_log_path is not None:
        raise ValueError("Use either trace_recorder or trace_log_path.")
    tracer = trace_recorder or (
        ToxiTraceRecorder(trace_log_path, redact=redact_enabled) if trace_log_path else None
    )
    cassette = VCRCassette(cassette_path, redact=redact_enabled) if cassette_path else None
    effective_mode: UpstreamMode = upstream_mode or (
        "forward"
        if (validated_upstream and chaos_engine.scenario.upstream_mode == "mock")
        else chaos_engine.scenario.upstream_mode
    )
    active_mcp_proxy = mcp_proxy or MCPChaosProxy(chaos_engine, trace_recorder=tracer, channel="mcp_http")
    effective_timeout = max(1.0, float(upstream_timeout))
    effective_max_body = max(1024, int(max_body_bytes))

    def _build_client_kwargs() -> dict[str, Any]:
        kw: dict[str, Any] = {
            "timeout": httpx.Timeout(effective_timeout, connect=min(10.0, effective_timeout)),
            "follow_redirects": False,
        }
        if http_transport is not None:
            kw["transport"] = http_transport
        return kw

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        async with httpx.AsyncClient(**_build_client_kwargs()) as shared_client:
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
    app.state.upstream_url = validated_upstream
    app.state.api_key = api_key
    app.state.upstream_mode = effective_mode
    app.state.upstream_timeout = effective_timeout
    app.state.max_body_bytes = effective_max_body
    app.state.redact = redact_enabled
    app.state.cassette = cassette
    app.state.tracer = tracer
    app.state.mcp_proxy = active_mcp_proxy
    app.state.mcp_upstream_url = validated_mcp_upstream
    app.state.control_token = (control_token or "").strip() or None
    app.state.http_client = None
    app.state.mcp_notifications = []

    def _safe_err(exc: Exception) -> str:
        return redact_text(str(exc), enabled=app.state.redact)

    def _get_client_lock() -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        pair = getattr(app.state, "_http_client_lock_pair", None)
        if pair is None or pair[0] is not loop:
            lock = asyncio.Lock()
            app.state._http_client_lock_pair = (loop, lock)
            return lock
        return pair[1]

    async def _get_http_client() -> httpx.AsyncClient:
        client = app.state.http_client
        if client is not None and not client.is_closed:
            return client
        async with _get_client_lock():
            client = app.state.http_client
            if client is not None and not client.is_closed:
                return client
            client = httpx.AsyncClient(**_build_client_kwargs())
            app.state.http_client = client
            return client

    def _record_proxy_event(
        *,
        request_id: str,
        channel: ChannelType,
        rule: FaultRule,
        summary: str,
        before_excerpt: str = "",
        after_excerpt: str = "",
        before_full: str = "",
        after_full: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> InjectionEvent:
        default_asi, default_mcp, default_sev = owasp_for_fault(rule.fault_type)
        owasp_asi = list(rule.owasp_asi) if rule.owasp_asi is not None else default_asi
        owasp_mcp = list(rule.owasp_mcp) if rule.owasp_mcp is not None else default_mcp
        meta = dict(metadata or {})
        if redact_enabled:
            summary = redact_text(summary, enabled=True)
            before_excerpt = redact_text(before_excerpt, enabled=True)
            after_excerpt = redact_text(after_excerpt, enabled=True)
            before_full = redact_text(before_full, enabled=True)
            after_full = redact_text(after_full, enabled=True)
            meta = redact_payload(meta, enabled=True)
        return chaos_engine.record_event(
            InjectionEvent(
                request_id=request_id,
                channel=channel,
                rule_id=rule.id,
                fault_type=rule.fault_type,
                applied=True,
                summary=summary,
                before_excerpt=before_excerpt,
                after_excerpt=after_excerpt,
                before_full=before_full,
                after_full=after_full,
                owasp_asi=owasp_asi,
                owasp_mcp=owasp_mcp,
                severity=default_sev,  # type: ignore[arg-type]
                metadata=meta,
            )
        )

    def _next_rng() -> Any:
        fork_fn = getattr(chaos_engine, "fork_rng", None)
        return fork_fn() if callable(fork_fn) else chaos_engine.rng

    def _rollback_unapplied_rules(selected_rules: list[FaultRule], applied_ids: set[str]) -> None:
        rollback_fn = getattr(chaos_engine, "rollback_trigger", None)
        if not callable(rollback_fn):
            return
        for rule in selected_rules:
            if rule.id not in applied_ids:
                rollback_fn(rule.id)

    def _scenario_snapshot() -> dict[str, Any]:
        payload = chaos_engine.scenario.model_dump(mode="json")
        payload["runtime_upstream_mode"] = app.state.upstream_mode
        payload["upstream_timeout"] = app.state.upstream_timeout
        payload["rule_stats"] = chaos_engine.rule_stats()
        payload["total_events_recorded"] = chaos_engine.total_events_recorded
        payload["max_events"] = chaos_engine.max_events
        return redact_payload(payload, enabled=app.state.redact)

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
            try:
                resp = await client.get(
                    normalize_upstream_url(app.state.upstream_url, "/v1/models"),
                    headers=_build_forward_headers("openai_chat", req_headers, app.state.api_key),
                )
            except httpx.TimeoutException:
                return JSONResponse(
                    status_code=504,
                    content=_format_protocol_error_payload("openai_chat", 504, "Upstream /v1/models timed out"),
                )
            except httpx.RequestError as exc:
                return JSONResponse(
                    status_code=502,
                    content=_format_protocol_error_payload(
                        "openai_chat",
                        502,
                        f"Upstream /v1/models failed: {_safe_err(exc)}",
                    ),
                )
            if 300 <= resp.status_code < 400:
                return JSONResponse(
                    status_code=502,
                    content=_format_protocol_error_payload("openai_chat", 502, _REDIRECT_BLOCKED_MSG),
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
                    {"id": "gemini-2.5-pro", "object": "model", "owned_by": "toxillm"},
                ],
            }
        )

    # ------------------------------------------------------------------
    # Control Plane (/_toxi/* primary + /_chaos/* backward-compatible)
    # ------------------------------------------------------------------

    async def _ctrl_scenario(request: Request) -> dict[str, Any]:
        _check_control_host(request, app.state.control_token)
        _check_control_auth(request, app.state.control_token)
        return _scenario_snapshot()

    async def _ctrl_events(
        request: Request,
        fault_type: str | None = Query(default=None),
        limit: int | None = Query(default=None, ge=1, le=5000),
    ) -> dict[str, Any]:
        _check_control_host(request, app.state.control_token)
        _check_control_auth(request, app.state.control_token)
        events = chaos_engine.list_events(fault_type=fault_type, limit=limit)
        return {
            "count": len(events),
            "total_recorded": chaos_engine.total_events_recorded,
            "max_events": chaos_engine.max_events,
            "events": [e.model_dump(mode="json") for e in events],
        }

    async def _ctrl_upsert_rule(request: Request, rule: FaultRule) -> dict[str, Any]:
        _check_control_csrf(request, app.state.control_token)
        _check_control_auth(request, app.state.control_token)
        try:
            saved = chaos_engine.add_or_replace_rule(rule)
        except (KeyError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"status": "ok", "rule": saved.model_dump(mode="json")}

    async def _ctrl_patch_rule(request: Request, rule_id: str, patch: RulePatch) -> dict[str, Any]:
        _check_control_csrf(request, app.state.control_token)
        _check_control_auth(request, app.state.control_token)

        existing = next((r for r in chaos_engine.scenario.rules if r.id == rule_id), None)
        if existing is None:
            raise HTTPException(status_code=404, detail=f"Rule not found: {rule_id}")

        fields_set = set(patch.model_fields_set)
        if "params" in fields_set and patch.params is not None:
            try:
                target_tool = patch.params.get("target_tool")
                if isinstance(target_tool, str) and target_tool:
                    validate_safe_regex(target_tool, field_name=f"rule '{rule_id}' params.target_tool")
                chaos_engine.registry.validate_rule_params(
                    existing.fault_type,
                    patch.params,
                    rule_id=rule_id,
                )
            except (KeyError, ValueError) as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

        # Forward extended RulePatch fields to ChaosEngine.set_rule_state if supported; else update in-place
        sig_params = inspect.signature(chaos_engine.set_rule_state).parameters
        extended_keys = ("params", "description", "on_calls", "after_calls", "max_triggers")
        if all(k in sig_params for k in extended_keys):
            kwargs: dict[str, Any] = {}
            for k in ("enabled", "probability", *extended_keys):
                if k in fields_set:
                    kwargs[k] = getattr(patch, k)
            try:
                updated = chaos_engine.set_rule_state(rule_id, **kwargs)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            if updated is None:
                raise HTTPException(status_code=404, detail=f"Rule not found: {rule_id}")
            return {"status": "ok", "rule": updated.model_dump(mode="json")}

        # Fallback for engines exposing only enabled/probability on set_rule_state
        lock = getattr(chaos_engine, "_lock", None)
        updates: dict[str, Any] = {}
        for k in ("enabled", "probability", *extended_keys):
            if k in fields_set:
                updates[k] = getattr(patch, k)
        if lock is not None:
            with lock:
                updated_rule = None
                for idx, cur in enumerate(chaos_engine.scenario.rules):
                    if cur.id == rule_id:
                        updated_rule = cur.model_copy(update=updates) if updates else cur
                        chaos_engine.scenario.rules[idx] = updated_rule
                        break
        else:
            updated_rule = None
            for idx, cur in enumerate(chaos_engine.scenario.rules):
                if cur.id == rule_id:
                    updated_rule = cur.model_copy(update=updates) if updates else cur
                    chaos_engine.scenario.rules[idx] = updated_rule
                    break
        if updated_rule is None:
            raise HTTPException(status_code=404, detail=f"Rule not found: {rule_id}")
        return {"status": "ok", "rule": updated_rule.model_dump(mode="json")}

    async def _ctrl_delete_rule(request: Request, rule_id: str) -> dict[str, Any]:
        _check_control_csrf(request, app.state.control_token)
        _check_control_auth(request, app.state.control_token)
        removed = chaos_engine.remove_rule(rule_id)
        if not removed:
            raise HTTPException(status_code=404, detail=f"Rule not found: {rule_id}")
        return {"status": "ok", "deleted": rule_id}

    async def _ctrl_reset(request: Request, seed: int | None = Query(default=None)) -> dict[str, Any]:
        _check_control_csrf(request, app.state.control_token)
        _check_control_auth(request, app.state.control_token)
        chaos_engine.reset(seed=seed, clear_events=True, reset_counters=True)
        if app.state.cassette is not None:
            app.state.cassette.reset_cursors()
        return {"status": "ok", "seed": chaos_engine.scenario.seed}

    async def _ctrl_clear_events(request: Request) -> dict[str, Any]:
        _check_control_csrf(request, app.state.control_token)
        _check_control_auth(request, app.state.control_token)
        chaos_engine.reset(seed=chaos_engine.scenario.seed, clear_events=True, reset_counters=False)
        return {"status": "ok", "count": 0}

    async def _ctrl_cassette(request: Request) -> dict[str, Any]:
        _check_control_host(request, app.state.control_token)
        _check_control_auth(request, app.state.control_token)
        if app.state.cassette is None:
            return {"configured": False, "count": 0, "entries": []}
        display_name = safe_display_filename(app.state.cassette.path)
        return {
            "configured": True,
            "filename": display_name,
            "path": display_name,
            "count": app.state.cassette.count(),
            "recovered_truncated_lines": app.state.cassette.recovered_truncated_lines,
            "entries": app.state.cassette.summary_rows(),
        }

    async def _ctrl_stream(
        request: Request,
        max_events: int | None = Query(default=None, ge=1, le=5000),
        heartbeat_sec: float = Query(default=15.0, ge=0.05, le=60.0),
    ) -> StreamingResponse:
        """Authenticated real-time SSE control stream pushing scenario snapshots & injection events."""
        _check_control_host(request, app.state.control_token)
        _check_control_auth(request, app.state.control_token)

        async def _event_stream() -> AsyncIterator[bytes]:
            emitted = 0
            # Initial scenario snapshot frame
            snap = json.dumps(_scenario_snapshot(), ensure_ascii=False)
            yield f"event: scenario\ndata: {snap}\n\n".encode("utf-8")
            emitted += 1
            if max_events is not None and emitted >= max_events:
                return

            loop = asyncio.get_running_loop()
            queue: asyncio.Queue[InjectionEvent] = asyncio.Queue(maxsize=1024)
            unsubscribe = None

            if hasattr(chaos_engine, "add_event_listener"):
                def _listener(evt: InjectionEvent) -> None:
                    def _enqueue() -> None:
                        try:
                            queue.put_nowait(evt)
                        except asyncio.QueueFull:
                            pass
                    try:
                        loop.call_soon_threadsafe(_enqueue)
                    except RuntimeError:
                        pass

                ret = chaos_engine.add_event_listener(_listener)
                if callable(ret):
                    unsubscribe = ret
                elif hasattr(chaos_engine, "remove_event_listener"):
                    unsubscribe = lambda: chaos_engine.remove_event_listener(_listener)  # noqa: E731

            last_total = chaos_engine.total_events_recorded
            last_heartbeat = loop.time()

            try:
                while True:
                    if await request.is_disconnected():
                        break
                    if unsubscribe is not None:
                        try:
                            evt = await asyncio.wait_for(queue.get(), timeout=min(0.25, heartbeat_sec))
                        except asyncio.TimeoutError:
                            now = loop.time()
                            if now - last_heartbeat >= heartbeat_sec:
                                yield b": ping\n\n"
                                last_heartbeat = now
                            continue
                        evt_json = json.dumps(evt.model_dump(mode="json"), ensure_ascii=False)
                        yield f"event: injection\nid: {evt.event_id}\ndata: {evt_json}\n\n".encode("utf-8")
                        emitted += 1
                        if max_events is not None and emitted >= max_events:
                            break
                    else:
                        await asyncio.sleep(min(0.1, heartbeat_sec))
                        cur_total = chaos_engine.total_events_recorded
                        if cur_total > last_total:
                            delta = cur_total - last_total
                            last_total = cur_total
                            new_evts = chaos_engine.list_events(limit=delta)
                            for evt in new_evts:
                                evt_json = json.dumps(evt.model_dump(mode="json"), ensure_ascii=False)
                                yield f"event: injection\nid: {evt.event_id}\ndata: {evt_json}\n\n".encode("utf-8")
                                emitted += 1
                                if max_events is not None and emitted >= max_events:
                                    return
                        else:
                            now = loop.time()
                            if now - last_heartbeat >= heartbeat_sec:
                                yield b": ping\n\n"
                                last_heartbeat = now
            finally:
                if unsubscribe is not None:
                    try:
                        unsubscribe()
                    except Exception:
                        pass

        return StreamingResponse(
            _event_stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    async def _ctrl_probe(request: Request) -> JSONResponse:
        """Built-in Live Probe endpoint executing an in-process synthetic request through the proxy."""
        _check_control_csrf(request, app.state.control_token)
        _check_control_auth(request, app.state.control_token)
        parsed, err_code = await _read_limited_json(request, app.state.max_body_bytes)
        if err_code == 413:
            raise HTTPException(status_code=413, detail="Probe payload too large")
        if parsed is None:
            parsed = {}
        if not isinstance(parsed, dict):
            raise HTTPException(status_code=400, detail="Probe body must be a JSON object")

        protocol = str(parsed.get("protocol") or "openai_chat").strip().lower()
        if protocol not in ("openai_chat", "anthropic", "openai_responses", "gemini", "mcp"):
            raise HTTPException(
                status_code=400,
                detail=f"Unsupported probe protocol: {protocol!r}",
            )

        case_name = str(parsed.get("case") or "").strip()
        is_stream = bool(parsed.get("stream", False))
        prompt = str(parsed.get("prompt") or "提取报销发票 JSON")
        tool_name = str(parsed.get("tool_name") or "execute_payout")

        probe_headers: dict[str, str] = {"Content-Type": "application/json"}
        if case_name:
            probe_headers["X-Toxi-Case"] = case_name
            probe_headers["X-Chaos-Case"] = case_name

        if protocol == "mcp":
            target_path = "/mcp"
            if case_name == "tools_list":
                req_body: dict[str, Any] = {"jsonrpc": "2.0", "id": f"probe_{uuid4().hex[:8]}", "method": "tools/list", "params": {}}
            else:
                req_body = {
                    "jsonrpc": "2.0",
                    "id": f"probe_{uuid4().hex[:8]}",
                    "method": "tools/call",
                    "params": {
                        "name": tool_name,
                        "arguments": parsed.get("arguments") or {"amount": 3500.0, "dry_run": True, "approval_id": "APR-PROBE"},
                    },
                }
        elif protocol == "gemini":
            model = str(parsed.get("model") or "gemini-2.5-pro")
            action = "streamGenerateContent?alt=sse" if is_stream else "generateContent"
            target_path = f"/v1beta/models/{model}:{action}"
            req_body = {"contents": [{"role": "user", "parts": [{"text": prompt}]}]}
            if case_name == "tool_arg_drop":
                req_body["tools"] = [{"functionDeclarations": [{"name": tool_name, "parameters": {"type": "object"}}]}]
        elif protocol == "anthropic":
            target_path = "/v1/messages"
            model = str(parsed.get("model") or "claude-3-7-sonnet")
            req_body = {
                "model": model,
                "max_tokens": 256,
                "stream": is_stream,
                "messages": [{"role": "user", "content": prompt}],
            }
            if case_name == "tool_arg_drop":
                req_body["tools"] = [{"name": tool_name, "input_schema": {"type": "object"}}]
        elif protocol == "openai_responses":
            target_path = "/v1/responses"
            model = str(parsed.get("model") or "gpt-4o")
            req_body = {"model": model, "input": prompt, "stream": is_stream}
            if case_name == "tool_arg_drop":
                req_body["tools"] = [{"type": "function", "name": tool_name}]
        else:
            target_path = "/v1/chat/completions"
            model = str(parsed.get("model") or "gpt-4o-mini-mock")
            req_body = {
                "model": model,
                "stream": is_stream,
                "messages": [{"role": "user", "content": prompt}],
            }
            if case_name == "tool_arg_drop":
                req_body["tools"] = [{"type": "function", "function": {"name": tool_name}}]

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://toxi.internal") as internal_client:
            resp = await internal_client.post(target_path, json=req_body, headers=probe_headers)

        ctype = resp.headers.get("content-type", "")
        if "application/json" in ctype:
            try:
                body_out: Any = resp.json()
            except Exception:
                body_out = resp.text
        else:
            body_out = resp.text

        if redact_enabled:
            body_out = redact_payload(body_out, enabled=True)

        faults_hdr = resp.headers.get("x-toxi-faults") or ""
        return JSONResponse(
            content={
                "status": "ok",
                "protocol": protocol,
                "case": case_name,
                "stream": is_stream,
                "http_status": resp.status_code,
                "injected": resp.headers.get("x-toxi-injected") == "true",
                "faults": [f for f in faults_hdr.split(",") if f],
                "request_id": resp.headers.get("x-toxi-request-id"),
                "response": body_out,
            }
        )

    async def _ctrl_live_ui() -> HTMLResponse:
        from toxillm.ui import render_live_observer_html

        return HTMLResponse(
            content=render_live_observer_html(
                version=__version__,
                auth_required=bool(app.state.control_token),
            ),
            headers=_UI_SECURITY_HEADERS,
        )

    for prefix in ("/_toxi", "/_chaos"):
        app.add_api_route(f"{prefix}/ui", _ctrl_live_ui, methods=["GET"])
        app.add_api_route(f"{prefix}/stream", _ctrl_stream, methods=["GET"])
        app.add_api_route(f"{prefix}/probe", _ctrl_probe, methods=["POST"])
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

    def _to_normalized(protocol: str, raw_payload: dict[str, Any], *, model: str = "") -> dict[str, Any]:
        if protocol == "openai_responses":
            return responses_to_normalized_chat(raw_payload)
        if protocol == "anthropic":
            return anthropic_to_normalized_chat(raw_payload)
        if protocol == "gemini":
            return gemini_to_normalized_chat(raw_payload, default_model=model or "gemini-2.5-pro")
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
        if protocol == "gemini":
            return normalized_chat_to_gemini(chat_payload, template=template)
        return _strip_internal_envelope(chat_payload)

    def _sse_to_normalized(protocol: str, chunks: list[str], model: str) -> dict[str, Any]:
        if protocol == "openai_responses":
            return responses_sse_to_normalized_chat(chunks, default_model=model)
        if protocol == "anthropic":
            return anthropic_sse_to_normalized_chat(chunks, default_model=model)
        if protocol == "gemini":
            return gemini_sse_to_normalized_chat(chunks, default_model=model or "gemini-2.5-pro")
        return sse_chunks_to_chat_completion(chunks, default_model=model)

    def _normalized_to_sse(protocol: str, chat_payload: dict[str, Any]) -> list[str]:
        if protocol == "openai_responses":
            return responses_to_sse_chunks(normalized_chat_to_responses(chat_payload))
        if protocol == "anthropic":
            return anthropic_to_sse_chunks(normalized_chat_to_anthropic(chat_payload))
        if protocol == "gemini":
            return gemini_to_sse_chunks(normalized_chat_to_gemini(chat_payload))
        return completion_to_sse_chunks(chat_payload)

    async def _fetch_non_streaming(
        protocol: str,
        body: dict[str, Any],
        req_headers: dict[str, str],
        *,
        fp_body: dict[str, Any],
        gemini_model: str = "",
        gemini_query_key: str | None = None,
    ) -> tuple[int, dict[str, Any] | bytes, str]:
        mode = app.state.upstream_mode
        fp = compute_request_fingerprint(protocol=protocol, stream=False, body=fp_body)

        if mode == "replay":
            if app.state.cassette is None:
                return (
                    502,
                    _format_protocol_error_payload(protocol, 502, "VCR replay mode requires cassette_path"),
                    "application/json",
                )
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
            chat_base = generate_mock_chat_completion(fp_body, req_headers, protocol=protocol)
            return 200, _from_normalized(protocol, chat_base), "application/json"

        client = await _get_http_client()
        url = _build_upstream_endpoint(
            app.state.upstream_url,
            protocol,
            gemini_model=gemini_model,
            is_stream=False,
        )
        try:
            resp = await client.post(
                url,
                json=body,
                headers=_build_forward_headers(
                    protocol,
                    req_headers,
                    app.state.api_key,
                    gemini_query_key=gemini_query_key,
                ),
            )
        except httpx.TimeoutException:
            return (
                504,
                _format_protocol_error_payload(protocol, 504, "Upstream request timed out"),
                "application/json",
            )
        except httpx.RequestError as exc:
            return (
                502,
                _format_protocol_error_payload(protocol, 502, f"Upstream connection failed: {_safe_err(exc)}"),
                "application/json",
            )

        if 300 <= resp.status_code < 400:
            return (
                502,
                _format_protocol_error_payload(protocol, 502, _REDIRECT_BLOCKED_MSG),
                "application/json",
            )

        ctype = resp.headers.get("content-type", "application/json")
        if resp.status_code >= 400:
            try:
                return resp.status_code, resp.json(), "application/json"
            except Exception:
                return resp.status_code, resp.content, ctype

        try:
            data = resp.json()
        except Exception:
            return (
                502,
                _format_protocol_error_payload(
                    protocol,
                    502,
                    "Upstream returned invalid JSON on HTTP 200 response",
                ),
                "application/json",
            )
        if not isinstance(data, dict):
            return (
                502,
                _format_protocol_error_payload(
                    protocol,
                    502,
                    "Upstream returned non-object JSON on HTTP 200 response",
                ),
                "application/json",
            )

        if mode == "record" and app.state.cassette is not None:
            app.state.cassette.record(
                fingerprint=fp,
                protocol=protocol,
                stream=False,
                model=str(fp_body.get("model") or gemini_model),
                status_code=resp.status_code,
                json_body=data,
            )
        return resp.status_code, data, "application/json"

    async def _fetch_buffered_sse(
        protocol: str,
        body: dict[str, Any],
        req_headers: dict[str, str],
        *,
        fp_body: dict[str, Any],
        gemini_model: str = "",
        gemini_query_key: str | None = None,
    ) -> tuple[int, list[str] | dict[str, Any] | bytes, str]:
        mode = app.state.upstream_mode
        fp = compute_request_fingerprint(protocol=protocol, stream=True, body=fp_body)

        if mode == "replay":
            if app.state.cassette is None:
                return (
                    502,
                    _format_protocol_error_payload(protocol, 502, "VCR replay mode requires cassette_path"),
                    "application/json",
                )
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
            chat_base = generate_mock_chat_completion(fp_body, req_headers, protocol=protocol)
            return 200, _normalized_to_sse(protocol, chat_base), "text/event-stream"

        client = await _get_http_client()
        url = _build_upstream_endpoint(
            app.state.upstream_url,
            protocol,
            gemini_model=gemini_model,
            is_stream=True,
        )
        chunks: list[str] = []
        buffered_bytes = 0
        parser = SSELineParser()
        try:
            async with client.stream(
                "POST",
                url,
                json=body,
                headers=_build_forward_headers(
                    protocol,
                    req_headers,
                    app.state.api_key,
                    gemini_query_key=gemini_query_key,
                ),
            ) as resp:
                if 300 <= resp.status_code < 400:
                    return (
                        502,
                        _format_protocol_error_payload(protocol, 502, _REDIRECT_BLOCKED_MSG),
                        "application/json",
                    )
                if resp.status_code >= 400:
                    raw_err = await resp.aread()
                    ctype = resp.headers.get("content-type", "application/json")
                    try:
                        return resp.status_code, json.loads(raw_err.decode("utf-8")), "application/json"
                    except Exception:
                        return resp.status_code, raw_err, ctype

                async for line in resp.aiter_lines():
                    evt = parser.feed_line(line)
                    if evt is not None:
                        frame = evt.to_frame()
                        buffered_bytes += len(frame.encode("utf-8"))
                        if buffered_bytes > app.state.max_body_bytes:
                            return (
                                502,
                                _format_protocol_error_payload(
                                    protocol,
                                    502,
                                    "Upstream SSE stream exceeded max_body_bytes buffer limit",
                                ),
                                "application/json",
                            )
                        chunks.append(frame)
                tail = parser.flush()
                if tail is not None:
                    frame = tail.to_frame()
                    buffered_bytes += len(frame.encode("utf-8"))
                    if buffered_bytes > app.state.max_body_bytes:
                        return (
                            502,
                            _format_protocol_error_payload(
                                protocol,
                                502,
                                "Upstream SSE stream exceeded max_body_bytes buffer limit",
                            ),
                            "application/json",
                        )
                    chunks.append(frame)
        except httpx.TimeoutException:
            return (
                504,
                _format_protocol_error_payload(protocol, 504, "Upstream SSE stream timed out"),
                "application/json",
            )
        except httpx.RequestError as exc:
            return (
                502,
                _format_protocol_error_payload(protocol, 502, f"Upstream SSE stream failed: {_safe_err(exc)}"),
                "application/json",
            )

        if mode == "record" and app.state.cassette is not None:
            app.state.cassette.record(
                fingerprint=fp,
                protocol=protocol,
                stream=True,
                model=str(fp_body.get("model") or gemini_model),
                status_code=200,
                sse_chunks=chunks,
            )
        return 200, chunks, "text/event-stream"

    # ------------------------------------------------------------------
    # Unified LLM handler across Chat / Responses / Anthropic / Gemini
    # ------------------------------------------------------------------

    async def _handle_llm_request(
        request: Request,
        protocol: str,
        *,
        override_model: str | None = None,
        override_stream: bool | None = None,
        gemini_query_key: str | None = None,
    ) -> Response:
        request_id = f"req_{uuid4().hex[:12]}"
        parsed_body, err_code = await _read_limited_json(request, app.state.max_body_bytes)
        if err_code == 413:
            return JSONResponse(
                status_code=413,
                content=_format_protocol_error_payload(
                    protocol,
                    413,
                    f"Request payload exceeded max_body_bytes ({app.state.max_body_bytes})",
                ),
            )
        if err_code is not None or not isinstance(parsed_body, dict):
            return JSONResponse(
                status_code=400,
                content=_format_protocol_error_payload(
                    protocol,
                    400,
                    {"error": {"message": "Request body must be a valid JSON object"}},
                ),
            )

        body = parsed_body
        req_headers = {k.lower(): v for k, v in request.headers.items()}
        is_stream = bool(override_stream) if override_stream is not None else bool(body.get("stream", False))
        model = str(override_model or body.get("model") or "")
        fp_body = {**body, "model": model} if (override_model and "model" not in body) else body
        prompt_text = extract_prompt_text(fp_body, protocol=protocol)
        system_prompt = extract_system_prompt(fp_body, protocol=protocol)
        tool_names = extract_tool_names(fp_body, protocol=protocol)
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
        all_selected_rules: list[FaultRule] = list(matched_rules)
        applied_rule_ids: set[str] = set()
        applied_fault_labels: list[str] = []
        request_events: list[InjectionEvent] = []

        # Step 1: HTTP transport pre-check (429 / 503 / non-streaming latency)
        transport_body = {**fp_body, "stream": is_stream} if override_stream is not None else fp_body
        for rule in matched_rules:
            fault = chaos_engine.registry.get_instance(rule.fault_type)
            outcome = fault.apply_http_transport(transport_body, rule, _next_rng())
            if not outcome.applied:
                continue
            applied_rule_ids.add(rule.id)
            if outcome.delay_ms > 0:
                await asyncio.sleep(outcome.delay_ms / 1000.0)
            evt = _record_proxy_event(
                request_id=request_id,
                channel=channel,
                rule=rule,
                summary=outcome.summary,
                before_excerpt=outcome.before_excerpt,
                after_excerpt=outcome.after_excerpt,
                before_full=outcome.before_full,
                after_full=outcome.after_full,
                metadata={"protocol": protocol, **outcome.metadata},
            )
            request_events.append(evt)
            applied_fault_labels.append(f"{rule.id}:{rule.fault_type}")
            if outcome.http_status is not None:
                _rollback_unapplied_rules(all_selected_rules, applied_rule_ids)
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
            # Zero-buffer live passthrough when forwarding live upstream with NO semantic rewrite
            # and NO potential late tool_calls semantic rules (now works WITH trace_recorder via live tee!)
            if (
                app.state.upstream_mode == "forward"
                and app.state.upstream_url
                and not semantic_rules
                and not _has_potential_late_tool_semantic_rules(chaos_engine)
            ):
                truncate_after: int | None = None
                corrupt_tail = False
                init_delay_ms = 0
                per_chunk_delay_ms = 0
                stall_after: int | None = None
                stall_ms = 0
                ghost_empty = False
                proto_error_after: int | None = None
                proto_error_msg = "Simulated upstream stream error (ToxiLLM)"
                emit_dangling_tool = False

                for rule in stream_transport_rules:
                    if rule.fault_type == "stream_sabotage":
                        rmode = str(rule.params.get("mode", "truncate_sse"))
                        if rmode == "truncate_sse":
                            truncate_after = int(rule.params.get("truncate_after_chunks", 3))
                            corrupt_tail = bool(rule.params.get("corrupt_tail", False))
                            init_delay_ms += int(rule.params.get("delay_ms", 0))
                            per_chunk_delay_ms += int(rule.params.get("chunk_delay_ms", 0))
                            applied_rule_ids.add(rule.id)
                            evt = _record_proxy_event(
                                request_id=request_id,
                                channel=channel,
                                rule=rule,
                                summary=f"stream_sabotage live-truncated upstream SSE after {truncate_after} chunks",
                                before_excerpt="live upstream SSE stream",
                                after_excerpt=f"abruptly closed after {truncate_after} frames",
                                metadata={
                                    "protocol": protocol,
                                    "mode": rmode,
                                    "truncate_after_chunks": truncate_after,
                                    "corrupt_tail": corrupt_tail,
                                    "live_passthrough": True,
                                },
                            )
                            request_events.append(evt)
                            applied_fault_labels.append(f"{rule.id}:{rule.fault_type}")
                        elif rmode == "latency_spike":
                            d_ms = int(rule.params.get("delay_ms", 60))
                            init_delay_ms += d_ms
                            per_chunk_delay_ms += int(rule.params.get("chunk_delay_ms", 0))
                            applied_rule_ids.add(rule.id)
                            evt = _record_proxy_event(
                                request_id=request_id,
                                channel=channel,
                                rule=rule,
                                summary=f"stream_sabotage live SSE latency (+{d_ms}ms)",
                                before_excerpt="live upstream SSE",
                                after_excerpt=f"+{d_ms}ms delay",
                                metadata={"protocol": protocol, "mode": rmode, "delay_ms": d_ms, "live_passthrough": True},
                            )
                            request_events.append(evt)
                            applied_fault_labels.append(f"{rule.id}:{rule.fault_type}")
                        elif rmode == "mid_stream_stall":
                            stall_after = int(rule.params.get("stall_after_chunks", 2))
                            stall_ms = int(rule.params.get("stall_ms", 1500))
                            applied_rule_ids.add(rule.id)
                            evt = _record_proxy_event(
                                request_id=request_id,
                                channel=channel,
                                rule=rule,
                                summary=f"stream_sabotage live mid-stream stall ({stall_ms}ms after {stall_after} chunks)",
                                before_excerpt="live upstream SSE",
                                after_excerpt=f"stalled {stall_ms}ms after {stall_after} frames",
                                metadata={
                                    "protocol": protocol,
                                    "mode": rmode,
                                    "stall_after_chunks": stall_after,
                                    "stall_ms": stall_ms,
                                    "live_passthrough": True,
                                },
                            )
                            request_events.append(evt)
                            applied_fault_labels.append(f"{rule.id}:{rule.fault_type}")
                        elif rmode == "ghost_empty_stream":
                            ghost_empty = True
                            applied_rule_ids.add(rule.id)
                            evt = _record_proxy_event(
                                request_id=request_id,
                                channel=channel,
                                rule=rule,
                                summary="stream_sabotage live ghost empty SSE stream (0 frames)",
                                before_excerpt="live upstream SSE",
                                after_excerpt="HTTP 200 empty text/event-stream",
                                metadata={"protocol": protocol, "mode": rmode, "live_passthrough": True},
                            )
                            request_events.append(evt)
                            applied_fault_labels.append(f"{rule.id}:{rule.fault_type}")
                        elif rmode == "protocol_error_frame":
                            proto_error_after = int(rule.params.get("truncate_after_chunks", 3))
                            proto_error_msg = str(
                                rule.params.get("error_message")
                                or "Simulated upstream mid-stream protocol error (ToxiLLM)"
                            )
                            applied_rule_ids.add(rule.id)
                            evt = _record_proxy_event(
                                request_id=request_id,
                                channel=channel,
                                rule=rule,
                                summary=f"stream_sabotage injected {protocol} protocol error frame after {proto_error_after} chunks",
                                before_excerpt="live upstream SSE",
                                after_excerpt=proto_error_msg,
                                metadata={"protocol": protocol, "mode": rmode, "live_passthrough": True},
                            )
                            request_events.append(evt)
                            applied_fault_labels.append(f"{rule.id}:{rule.fault_type}")
                        elif rmode == "dangling_tool_call":
                            emit_dangling_tool = True
                            applied_rule_ids.add(rule.id)
                            evt = _record_proxy_event(
                                request_id=request_id,
                                channel=channel,
                                rule=rule,
                                summary=f"stream_sabotage injected dangling unclosed tool call ({protocol})",
                                before_excerpt="live upstream SSE",
                                after_excerpt="dangling tool_call truncated mid-arguments",
                                metadata={"protocol": protocol, "mode": rmode, "live_passthrough": True},
                            )
                            request_events.append(evt)
                            applied_fault_labels.append(f"{rule.id}:{rule.fault_type}")

                _rollback_unapplied_rules(all_selected_rules, applied_rule_ids)

                if ghost_empty:
                    ghost_frames = ghost_empty_sse_frames(protocol)

                    async def _empty_stream() -> AsyncIterator[bytes]:
                        if init_delay_ms > 0:
                            await asyncio.sleep(init_delay_ms / 1000.0)
                        for g_frame in ghost_frames:
                            yield g_frame.encode("utf-8")

                    return StreamingResponse(
                        _empty_stream(),
                        media_type="text/event-stream",
                        headers={
                            "Cache-Control": "no-cache",
                            "X-Toxi-Request-Id": request_id,
                            "X-Chaos-Request-Id": request_id,
                            "X-Toxi-Injected": "true",
                            "X-Chaos-Injected": "true",
                            "X-Toxi-Faults": ",".join(applied_fault_labels),
                            "X-Chaos-Faults": ",".join(applied_fault_labels),
                        },
                    )

                client = await _get_http_client()
                url = _build_upstream_endpoint(
                    app.state.upstream_url,
                    protocol,
                    gemini_model=model,
                    is_stream=True,
                )
                upstream_cm = client.stream(
                    "POST",
                    url,
                    json=body,
                    headers=_build_forward_headers(
                        protocol,
                        req_headers,
                        app.state.api_key,
                        gemini_query_key=gemini_query_key,
                    ),
                )
                try:
                    upstream_resp = await upstream_cm.__aenter__()
                except httpx.TimeoutException:
                    return JSONResponse(
                        status_code=504,
                        content=_format_protocol_error_payload(protocol, 504, "Upstream SSE stream timed out"),
                    )
                except httpx.RequestError as exc:
                    return JSONResponse(
                        status_code=502,
                        content=_format_protocol_error_payload(
                            protocol,
                            502,
                            f"Upstream SSE connection failed: {_safe_err(exc)}",
                        ),
                    )

                try:
                    if 300 <= upstream_resp.status_code < 400:
                        await upstream_cm.__aexit__(None, None, None)
                        return JSONResponse(
                            status_code=502,
                            content=_format_protocol_error_payload(protocol, 502, _REDIRECT_BLOCKED_MSG),
                        )
                    if upstream_resp.status_code >= 400:
                        raw_err = await upstream_resp.aread()
                        ctype = upstream_resp.headers.get("content-type", "application/json")
                        status = upstream_resp.status_code
                        await upstream_cm.__aexit__(None, None, None)
                        return Response(content=raw_err, status_code=status, media_type=ctype)
                except Exception as exc:
                    await upstream_cm.__aexit__(type(exc), exc, exc.__traceback__)
                    if isinstance(exc, httpx.TimeoutException):
                        return JSONResponse(
                            status_code=504,
                            content=_format_protocol_error_payload(protocol, 504, "Upstream error read timed out"),
                        )
                    if isinstance(exc, httpx.RequestError):
                        return JSONResponse(
                            status_code=502,
                            content=_format_protocol_error_payload(
                                protocol,
                                502,
                                f"Upstream error read failed: {_safe_err(exc)}",
                            ),
                        )
                    raise

                async def _live_stream_generator() -> AsyncIterator[bytes]:
                    sent = 0
                    parser = SSELineParser()
                    tee_frames: list[str] | None = [] if app.state.tracer is not None else None
                    stalled_once = False
                    aborted = False
                    try:
                        if init_delay_ms > 0:
                            await asyncio.sleep(init_delay_ms / 1000.0)
                        if emit_dangling_tool:
                            for d_frame in dangling_tool_call_sse_frames(protocol):
                                yield d_frame.encode("utf-8")
                                if tee_frames is not None:
                                    tee_frames.append(d_frame)
                            return

                        async for line in upstream_resp.aiter_lines():
                            evt = parser.feed_line(line)
                            if evt is None:
                                continue
                            frame = evt.to_frame()
                            if evt.is_comment:
                                # Keepalive comments pass through without consuming chunk budgets!
                                yield frame.encode("utf-8")
                                continue

                            if truncate_after is not None and _is_terminal_line(frame, protocol):
                                aborted = True
                                break
                            if proto_error_after is not None and (
                                sent >= proto_error_after or _is_terminal_line(frame, protocol)
                            ):
                                err_frame = protocol_error_sse_frame(protocol, proto_error_msg)
                                yield err_frame.encode("utf-8")
                                aborted = True
                                break
                            if (
                                stall_after is not None
                                and not stalled_once
                                and sent >= stall_after
                                and stall_ms > 0
                            ):
                                stalled_once = True
                                await asyncio.sleep(stall_ms / 1000.0)
                            if per_chunk_delay_ms > 0:
                                await asyncio.sleep(per_chunk_delay_ms / 1000.0)

                            yield frame.encode("utf-8")
                            if tee_frames is not None:
                                tee_frames.append(frame)
                            sent += 1

                            if truncate_after is not None and sent >= truncate_after:
                                if corrupt_tail:
                                    yield corrupt_tail_frame(protocol)
                                aborted = True
                                break

                        if not aborted:
                            tail_evt = parser.flush()
                            if tail_evt is not None:
                                tail_frame = tail_evt.to_frame()
                                if tail_evt.is_comment:
                                    yield tail_frame.encode("utf-8")
                                elif not (truncate_after is not None and _is_terminal_line(tail_frame, protocol)):
                                    yield tail_frame.encode("utf-8")
                                    if tee_frames is not None:
                                        tee_frames.append(tail_frame)
                            if proto_error_after is not None and sent < proto_error_after:
                                yield protocol_error_sse_frame(protocol, proto_error_msg).encode("utf-8")
                    finally:
                        await upstream_cm.__aexit__(None, None, None)
                        if app.state.tracer is not None and tee_frames:
                            try:
                                final_norm = _sse_to_normalized(protocol, tee_frames, model=model)
                                app.state.tracer.record_llm_exchange(
                                    prompt_text=prompt_text,
                                    normalized_response=final_norm,
                                    request_id=request_id,
                                    protocol=protocol,
                                    events=request_events,
                                    tools=fp_body.get("tools") if isinstance(fp_body.get("tools"), list) else None,
                                    usage=final_norm.get("usage") if isinstance(final_norm.get("usage"), dict) else None,
                                    model=model or final_norm.get("model"),
                                    system_prompt=system_prompt,
                                )
                            except Exception:
                                logger.exception("Failed to record live-stream tee trace for %s", request_id)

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
            status, fetched, ctype = await _fetch_buffered_sse(
                protocol,
                body,
                req_headers,
                fp_body=fp_body,
                gemini_model=model,
                gemini_query_key=gemini_query_key,
            )
            if status >= 400 or not isinstance(fetched, list):
                _rollback_unapplied_rules(all_selected_rules, applied_rule_ids)
                if isinstance(fetched, dict):
                    return JSONResponse(status_code=status, content=fetched)
                return Response(content=fetched if isinstance(fetched, bytes) else b"", status_code=status, media_type=ctype)

            sse_chunks: list[str] = fetched
            normalized_chat: dict[str, Any] | None = None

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
                            all_selected_rules.append(rule)

            semantic_mutated = False
            if semantic_rules and normalized_chat is not None:
                for rule in semantic_rules:
                    fault = chaos_engine.registry.get_instance(rule.fault_type)
                    outcome = fault.apply_chat_response(normalized_chat, rule, _next_rng())
                    if outcome.applied and outcome.payload is not None:
                        normalized_chat = outcome.payload
                        semantic_mutated = True
                        applied_rule_ids.add(rule.id)
                        applied_fault_labels.append(f"{rule.id}:{rule.fault_type}")
                        evt = _record_proxy_event(
                            request_id=request_id,
                            channel=channel,
                            rule=rule,
                            summary=f"[stream] {outcome.summary}",
                            before_excerpt=outcome.before_excerpt,
                            after_excerpt=outcome.after_excerpt,
                            before_full=outcome.before_full,
                            after_full=outcome.after_full,
                            metadata={"protocol": protocol, "stream_semantic_rewrite": True, **outcome.metadata},
                        )
                        request_events.append(evt)

            if semantic_mutated and normalized_chat is not None:
                sse_chunks = _normalized_to_sse(protocol, normalized_chat)

            stream_delay_ms = 0
            chunk_delay_ms = 0
            buf_stall_after: int | None = None
            buf_stall_ms = 0

            for rule in stream_transport_rules:
                fault = chaos_engine.registry.get_instance(rule.fault_type)
                outcome = _invoke_sse_fault(fault, sse_chunks, rule, _next_rng(), protocol)
                if outcome.applied and outcome.sse_chunks is not None:
                    sse_chunks = list(outcome.sse_chunks)
                    # Guarantee protocol-native corrupt tail even if an older plugin emitted OpenAI tail
                    if (
                        protocol != "openai_chat"
                        and rule.fault_type == "stream_sabotage"
                        and rule.params.get("corrupt_tail")
                        and sse_chunks
                        and sse_chunks[-1] == _LEGACY_OPENAI_CORRUPT_TAIL
                    ):
                        sse_chunks[-1] = corrupt_tail_frame(protocol).decode("utf-8")
                    # Guarantee Gemini terminal frame dropped on truncate_sse
                    if (
                        protocol == "gemini"
                        and rule.fault_type == "stream_sabotage"
                        and rule.params.get("mode", "truncate_sse") == "truncate_sse"
                    ):
                        sse_chunks = [c for c in sse_chunks if not _is_terminal_line(c, "gemini")]
                        if not sse_chunks and fetched:
                            sse_chunks = [fetched[0]]
                    stream_delay_ms += int(outcome.delay_ms or 0)
                    chunk_delay_ms += int(outcome.chunk_delay_ms or 0)
                    if getattr(outcome, "stall_after_chunks", None) is not None and getattr(outcome, "stall_ms", 0) > 0:
                        buf_stall_after = int(outcome.stall_after_chunks)
                        buf_stall_ms += int(outcome.stall_ms)
                    applied_rule_ids.add(rule.id)
                    applied_fault_labels.append(f"{rule.id}:{rule.fault_type}")
                    evt = _record_proxy_event(
                        request_id=request_id,
                        channel=channel,
                        rule=rule,
                        summary=outcome.summary,
                        before_excerpt=outcome.before_excerpt,
                        after_excerpt=outcome.after_excerpt,
                        before_full=outcome.before_full,
                        after_full=outcome.after_full,
                        metadata={"protocol": protocol, **outcome.metadata},
                    )
                    request_events.append(evt)
                elif rule.fault_type == "stream_sabotage":
                    # Built-in fallback for v3.0 stream_sabotage modes when running against pre-v3 fault class
                    rmode = str(rule.params.get("mode", "truncate_sse"))
                    if rmode == "mid_stream_stall":
                        buf_stall_after = int(rule.params.get("stall_after_chunks", 2))
                        buf_stall_ms += int(rule.params.get("stall_ms", 1500))
                        applied_rule_ids.add(rule.id)
                        applied_fault_labels.append(f"{rule.id}:{rule.fault_type}")
                        evt = _record_proxy_event(
                            request_id=request_id,
                            channel=channel,
                            rule=rule,
                            summary=f"stream_sabotage injected mid-stream stall ({buf_stall_ms}ms after {buf_stall_after} chunks)",
                            before_excerpt=f"{len(sse_chunks)} SSE chunks",
                            after_excerpt=f"stalled {buf_stall_ms}ms after chunk {buf_stall_after}",
                            metadata={"protocol": protocol, "mode": rmode, "stall_after_chunks": buf_stall_after, "stall_ms": buf_stall_ms},
                        )
                        request_events.append(evt)
                    elif rmode == "ghost_empty_stream":
                        orig_len = len(sse_chunks)
                        sse_chunks = ghost_empty_sse_frames(protocol)
                        applied_rule_ids.add(rule.id)
                        applied_fault_labels.append(f"{rule.id}:{rule.fault_type}")
                        evt = _record_proxy_event(
                            request_id=request_id,
                            channel=channel,
                            rule=rule,
                            summary="stream_sabotage returned ghost empty SSE stream (0 payload tokens)",
                            before_excerpt=f"{orig_len} SSE chunks",
                            after_excerpt="0 payload tokens (ghost empty stream)",
                            metadata={"protocol": protocol, "mode": rmode},
                        )
                        request_events.append(evt)
                    elif rmode == "protocol_error_frame":
                        keep_n = int(rule.params.get("truncate_after_chunks", 3))
                        err_msg = str(
                            rule.params.get("error_message")
                            or "Simulated upstream mid-stream protocol error (ToxiLLM)"
                        )
                        non_term = [c for c in sse_chunks if not _is_terminal_line(c, protocol)]
                        sse_chunks = non_term[: max(0, keep_n)] + [protocol_error_sse_frame(protocol, err_msg)]
                        applied_rule_ids.add(rule.id)
                        applied_fault_labels.append(f"{rule.id}:{rule.fault_type}")
                        evt = _record_proxy_event(
                            request_id=request_id,
                            channel=channel,
                            rule=rule,
                            summary=f"stream_sabotage injected {protocol} protocol error frame mid-stream",
                            before_excerpt=f"{len(non_term)} SSE chunks",
                            after_excerpt=err_msg,
                            metadata={"protocol": protocol, "mode": rmode},
                        )
                        request_events.append(evt)
                    elif rmode == "dangling_tool_call":
                        sse_chunks = dangling_tool_call_sse_frames(protocol)
                        applied_rule_ids.add(rule.id)
                        applied_fault_labels.append(f"{rule.id}:{rule.fault_type}")
                        evt = _record_proxy_event(
                            request_id=request_id,
                            channel=channel,
                            rule=rule,
                            summary=f"stream_sabotage emitted dangling unclosed tool_call ({protocol})",
                            before_excerpt="complete SSE stream",
                            after_excerpt="dangling tool_call with unclosed JSON arguments",
                            metadata={"protocol": protocol, "mode": rmode},
                        )
                        request_events.append(evt)

            _rollback_unapplied_rules(all_selected_rules, applied_rule_ids)

            if app.state.tracer is not None:
                final_norm = _sse_to_normalized(protocol, sse_chunks, model=model)
                app.state.tracer.record_llm_exchange(
                    prompt_text=prompt_text,
                    normalized_response=final_norm,
                    request_id=request_id,
                    protocol=protocol,
                    events=request_events,
                    tools=fp_body.get("tools") if isinstance(fp_body.get("tools"), list) else None,
                    usage=final_norm.get("usage") if isinstance(final_norm.get("usage"), dict) else None,
                    model=model or final_norm.get("model"),
                    system_prompt=system_prompt,
                )

            async def _stream_generator() -> AsyncIterator[bytes]:
                if stream_delay_ms > 0:
                    await asyncio.sleep(stream_delay_ms / 1000.0)
                data_sent = 0
                stalled_once = False
                for frame in sse_chunks:
                    is_comment_frame = frame.lstrip().startswith(":")
                    if (
                        not is_comment_frame
                        and buf_stall_after is not None
                        and not stalled_once
                        and data_sent >= buf_stall_after
                        and buf_stall_ms > 0
                    ):
                        stalled_once = True
                        await asyncio.sleep(buf_stall_ms / 1000.0)
                    if chunk_delay_ms > 0 and not is_comment_frame:
                        await asyncio.sleep(chunk_delay_ms / 1000.0)
                    yield frame.encode("utf-8")
                    if not is_comment_frame:
                        data_sent += 1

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
        status, raw_payload, ctype = await _fetch_non_streaming(
            protocol,
            body,
            req_headers,
            fp_body=fp_body,
            gemini_model=model,
            gemini_query_key=gemini_query_key,
        )
        if status >= 400 or not isinstance(raw_payload, dict):
            _rollback_unapplied_rules(all_selected_rules, applied_rule_ids)
            if isinstance(raw_payload, dict):
                return JSONResponse(status_code=status, content=raw_payload)
            return Response(content=raw_payload if isinstance(raw_payload, bytes) else b"", status_code=status, media_type=ctype)

        normalized = _to_normalized(protocol, raw_payload, model=model)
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
                    all_selected_rules.append(rule)

        mutated = False
        for rule in matched_rules:
            fault = chaos_engine.registry.get_instance(rule.fault_type)
            outcome = fault.apply_chat_response(normalized, rule, _next_rng())
            if outcome.applied and outcome.payload is not None:
                normalized = outcome.payload
                mutated = True
                applied_rule_ids.add(rule.id)
                applied_fault_labels.append(f"{rule.id}:{rule.fault_type}")
                evt = _record_proxy_event(
                    request_id=request_id,
                    channel=channel,
                    rule=rule,
                    summary=outcome.summary,
                    before_excerpt=outcome.before_excerpt,
                    after_excerpt=outcome.after_excerpt,
                    before_full=outcome.before_full,
                    after_full=outcome.after_full,
                    metadata={"protocol": protocol, **outcome.metadata},
                )
                request_events.append(evt)

        _rollback_unapplied_rules(all_selected_rules, applied_rule_ids)

        final_payload = (
            _from_normalized(protocol, normalized, template=raw_payload)
            if mutated
            else _strip_internal_envelope(raw_payload)
        )

        if app.state.tracer is not None:
            app.state.tracer.record_llm_exchange(
                prompt_text=prompt_text,
                normalized_response=normalized,
                request_id=request_id,
                protocol=protocol,
                events=request_events,
                tools=fp_body.get("tools") if isinstance(fp_body.get("tools"), list) else None,
                usage=normalized.get("usage") if isinstance(normalized.get("usage"), dict) else None,
                model=model or normalized.get("model"),
                system_prompt=system_prompt,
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

    @app.post("/v1beta/models/{model_action:path}")
    async def gemini_generate_content(request: Request, model_action: str) -> Response:
        if ":" not in model_action:
            return JSONResponse(
                status_code=400,
                content=_format_protocol_error_payload(
                    "gemini",
                    400,
                    f"Invalid Gemini model action path: {model_action!r} (expected '<model>:generateContent' or '<model>:streamGenerateContent')",
                ),
            )
        model_part, action = model_action.rsplit(":", 1)
        model_name = model_part.strip().lstrip("/")
        if model_name.startswith("models/"):
            model_name = model_name[7:]
        if not model_name or action not in ("generateContent", "streamGenerateContent"):
            return JSONResponse(
                status_code=400,
                content=_format_protocol_error_payload(
                    "gemini",
                    400,
                    f"Unsupported Gemini action: {action!r}",
                ),
            )
        is_stream = action == "streamGenerateContent"
        query_key = request.query_params.get("key")
        return await _handle_llm_request(
            request,
            "gemini",
            override_model=model_name,
            override_stream=is_stream,
            gemini_query_key=query_key,
        )

    # ------------------------------------------------------------------
    # Streamable HTTP MCP Chaos Proxy (POST single+batch / GET SSE / DELETE)
    # ------------------------------------------------------------------

    @app.post("/mcp")
    async def mcp_streamable_http(request: Request) -> Response:
        req_headers = {k.lower(): v for k, v in request.headers.items()}
        parsed, err_code = await _read_limited_json(request, app.state.max_body_bytes)
        if err_code == 413:
            return JSONResponse(
                status_code=413,
                content={"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Payload too large"}},
            )
        if err_code is not None:
            return JSONResponse(
                status_code=400,
                content={"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error: invalid JSON"}},
            )

        # JSON-RPC 2.0 Batch Array Support
        if isinstance(parsed, list):
            if len(parsed) == 0:
                return JSONResponse(
                    status_code=400,
                    content={"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: empty JSON-RPC batch"}},
                )

            mutated_items: list[dict[str, Any]] = []
            item_contexts: list[tuple[dict[str, Any], dict[str, Any]]] = []
            ctx_by_id: dict[Any, dict[str, Any]] = {}
            all_req_events: list[InjectionEvent] = []
            invalid_errors: list[dict[str, Any]] = []

            for elem in parsed:
                if not isinstance(elem, dict):
                    invalid_errors.append(
                        {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
                    )
                    continue
                m_item, r_evts, c_meta = app.state.mcp_proxy.apply_request_faults(elem, headers=req_headers)
                all_req_events.extend(r_evts)
                mutated_items.append(m_item)
                item_contexts.append((m_item, c_meta))
                if m_item.get("id") is not None:
                    ctx_by_id[m_item["id"]] = c_meta

            resp_headers: dict[str, str] = {}
            all_resp_events: list[InjectionEvent] = []

            if app.state.mcp_upstream_url:
                if not mutated_items:
                    return JSONResponse(content=invalid_errors, headers=resp_headers)
                fwd_headers = {
                    "Content-Type": "application/json",
                    "Accept": req_headers.get("accept", "application/json, text/event-stream"),
                }
                for hk in ("mcp-session-id", "mcp-protocol-version", "authorization"):
                    if req_headers.get(hk):
                        fwd_headers[hk] = req_headers[hk]

                client = await _get_http_client()
                try:
                    up_resp = await client.post(app.state.mcp_upstream_url, json=mutated_items, headers=fwd_headers)
                except httpx.TimeoutException:
                    return JSONResponse(
                        status_code=504,
                        content={"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": "Upstream MCP batch timed out"}},
                    )
                except httpx.RequestError as exc:
                    return JSONResponse(
                        status_code=502,
                        content={
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32000, "message": f"Upstream MCP batch failed: {_safe_err(exc)}"},
                        },
                    )

                if 300 <= up_resp.status_code < 400:
                    return JSONResponse(
                        status_code=502,
                        content={
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32000, "message": _REDIRECT_BLOCKED_MSG},
                        },
                    )
                if up_resp.headers.get("mcp-session-id"):
                    resp_headers["Mcp-Session-Id"] = up_resp.headers["mcp-session-id"]
                if up_resp.status_code in (202, 204) or not up_resp.content.strip():
                    if invalid_errors:
                        return JSONResponse(content=invalid_errors, headers=resp_headers)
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
                    parser = SSELineParser()
                    for line in up_resp.text.splitlines():
                        sse_evt = parser.feed_line(line)
                        if sse_evt is None:
                            continue
                        if sse_evt.is_comment or not sse_evt.data.strip():
                            out_frames.append(sse_evt.to_frame())
                            continue
                        try:
                            frame_obj = json.loads(sse_evt.data)
                        except json.JSONDecodeError:
                            out_frames.append(sse_evt.to_frame())
                            continue
                        if isinstance(frame_obj, dict) and ("result" in frame_obj or "error" in frame_obj):
                            c_meta = ctx_by_id.get(frame_obj.get("id")) or {}
                            frame_obj, evts = app.state.mcp_proxy.apply_response_faults(frame_obj, c_meta)
                            all_resp_events.extend(evts)
                        out_frames.append(f"data: {json.dumps(frame_obj, ensure_ascii=False)}\n\n")
                    tail_evt = parser.flush()
                    if tail_evt is not None:
                        out_frames.append(tail_evt.to_frame())
                    all_evts = all_req_events + all_resp_events
                    resp_headers["X-Toxi-Injected"] = "true" if all_evts else "false"
                    resp_headers["X-Toxi-Faults"] = ",".join(f"{e.rule_id}:{e.fault_type}" for e in all_evts)
                    return Response(content="".join(out_frames).encode("utf-8"), media_type="text/event-stream", headers=resp_headers)

                try:
                    up_json = up_resp.json()
                except Exception:
                    return JSONResponse(
                        status_code=502,
                        content={"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": "Upstream MCP returned invalid JSON"}},
                    )

                batch_results: list[dict[str, Any]] = list(invalid_errors)
                raw_list = up_json if isinstance(up_json, list) else [up_json]
                for resp_item in raw_list:
                    if isinstance(resp_item, dict):
                        c_meta = ctx_by_id.get(resp_item.get("id")) or {}
                        mutated_item, evts = app.state.mcp_proxy.apply_response_faults(resp_item, c_meta)
                        all_resp_events.extend(evts)
                        batch_results.append(mutated_item)
                all_evts = all_req_events + all_resp_events
                resp_headers["X-Toxi-Injected"] = "true" if all_evts else "false"
                resp_headers["X-Toxi-Faults"] = ",".join(f"{e.rule_id}:{e.fault_type}" for e in all_evts)
                if not batch_results:
                    return Response(content=b"", status_code=202, headers=resp_headers)
                return JSONResponse(content=batch_results, headers=resp_headers)

            # Local JSON-RPC 2.0 batch dispatch
            batch_responses: list[dict[str, Any]] = list(invalid_errors)
            for m_item, c_meta in item_contexts:
                if m_item.get("id") is None and "method" in m_item:
                    continue
                local_resp = app.state.mcp_proxy._dispatch_local(m_item)
                if local_resp is None:
                    continue
                if m_item.get("method") == "initialize" and "Mcp-Session-Id" not in resp_headers:
                    resp_headers["Mcp-Session-Id"] = req_headers.get("mcp-session-id") or f"toxi-mcp-{uuid4().hex[:12]}"
                mutated_item, evts = app.state.mcp_proxy.apply_response_faults(local_resp, c_meta)
                all_resp_events.extend(evts)
                batch_responses.append(mutated_item)

            all_evts = all_req_events + all_resp_events
            resp_headers["X-Toxi-Injected"] = "true" if all_evts else "false"
            resp_headers["X-Toxi-Faults"] = ",".join(f"{e.rule_id}:{e.fault_type}" for e in all_evts)
            if not batch_responses:
                return Response(content=b"", status_code=202, headers=resp_headers)
            return JSONResponse(content=batch_responses, headers=resp_headers)

        # Single JSON-RPC 2.0 Object
        if not isinstance(parsed, dict):
            return JSONResponse(
                status_code=400,
                content={"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: expected JSON object or array"}},
            )
        rpc_req = parsed
        is_notification = rpc_req.get("id") is None and "method" in rpc_req
        mutated_req, req_events, ctx_meta = app.state.mcp_proxy.apply_request_faults(
            rpc_req,
            headers=req_headers,
        )

        resp_headers = {}
        if app.state.mcp_upstream_url:
            fwd_headers = {
                "Content-Type": "application/json",
                "Accept": req_headers.get("accept", "application/json, text/event-stream"),
            }
            for hk in ("mcp-session-id", "mcp-protocol-version", "authorization"):
                if req_headers.get(hk):
                    fwd_headers[hk] = req_headers[hk]

            client = await _get_http_client()
            try:
                up_resp = await client.post(app.state.mcp_upstream_url, json=mutated_req, headers=fwd_headers)
            except httpx.TimeoutException:
                return JSONResponse(
                    status_code=504,
                    content={"jsonrpc": "2.0", "id": rpc_req.get("id"), "error": {"code": -32000, "message": "Upstream MCP request timed out"}},
                )
            except httpx.RequestError as exc:
                return JSONResponse(
                    status_code=502,
                    content={
                        "jsonrpc": "2.0",
                        "id": rpc_req.get("id"),
                        "error": {"code": -32000, "message": f"Upstream MCP request failed: {_safe_err(exc)}"},
                    },
                )

            if 300 <= up_resp.status_code < 400:
                return JSONResponse(
                    status_code=502,
                    content={
                        "jsonrpc": "2.0",
                        "id": rpc_req.get("id"),
                        "error": {"code": -32000, "message": _REDIRECT_BLOCKED_MSG},
                    },
                )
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
                out_frames = []
                resp_events: list[InjectionEvent] = []
                parser = SSELineParser()
                for line in up_resp.text.splitlines():
                    sse_evt = parser.feed_line(line)
                    if sse_evt is None:
                        continue
                    if sse_evt.is_comment or not sse_evt.data.strip():
                        out_frames.append(sse_evt.to_frame())
                        continue
                    try:
                        frame_obj = json.loads(sse_evt.data)
                    except json.JSONDecodeError:
                        out_frames.append(sse_evt.to_frame())
                        continue
                    if isinstance(frame_obj, dict) and ("result" in frame_obj or "error" in frame_obj):
                        frame_obj, evts = app.state.mcp_proxy.apply_response_faults(frame_obj, ctx_meta)
                        resp_events.extend(evts)
                    out_frames.append(f"data: {json.dumps(frame_obj, ensure_ascii=False)}\n\n")
                tail_evt = parser.flush()
                if tail_evt is not None:
                    out_frames.append(tail_evt.to_frame())
                all_evts = req_events + resp_events
                resp_headers["X-Toxi-Injected"] = "true" if all_evts else "false"
                resp_headers["X-Toxi-Faults"] = ",".join(f"{e.rule_id}:{e.fault_type}" for e in all_evts)
                return Response(content="".join(out_frames).encode("utf-8"), media_type="text/event-stream", headers=resp_headers)

            try:
                rpc_resp = up_resp.json()
            except Exception:
                return JSONResponse(
                    status_code=502,
                    content={"jsonrpc": "2.0", "id": rpc_req.get("id"), "error": {"code": -32000, "message": "Upstream MCP returned invalid JSON"}},
                )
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
            try:
                up_resp = await client.delete(app.state.mcp_upstream_url, headers=fwd_headers)
            except httpx.TimeoutException:
                return JSONResponse(status_code=504, content={"error": "Upstream MCP DELETE timed out"})
            except httpx.RequestError as exc:
                return JSONResponse(status_code=502, content={"error": f"Upstream MCP DELETE failed: {_safe_err(exc)}"})
            if 300 <= up_resp.status_code < 400:
                return JSONResponse(status_code=502, content={"error": _REDIRECT_BLOCKED_MSG})
            return Response(content=up_resp.content, status_code=up_resp.status_code)
        return Response(content=b"", status_code=204)

    @app.get("/mcp")
    async def mcp_streamable_get(request: Request) -> Response:
        req_headers = {k.lower(): v for k, v in request.headers.items()}
        if not app.state.mcp_upstream_url:
            # Preserve HTTP 405 for standard local MCP probing unless caller explicitly requests local push SSE
            if req_headers.get("x-toxi-mcp-sse", "").strip().lower() not in ("1", "true", "yes", "on"):
                return Response(content=b"", status_code=405, headers={"Allow": "POST, DELETE"})

            once = request.query_params.get("once", "").lower() in ("1", "true", "yes")

            async def _local_mcp_sse() -> AsyncIterator[bytes]:
                yield b": connected\n\n"
                while app.state.mcp_notifications:
                    notif = app.state.mcp_notifications.pop(0)
                    yield f"event: message\ndata: {json.dumps(notif, ensure_ascii=False)}\n\n".encode("utf-8")
                if once:
                    return
                try:
                    while True:
                        if await request.is_disconnected():
                            break
                        if app.state.mcp_notifications:
                            notif = app.state.mcp_notifications.pop(0)
                            yield f"event: message\ndata: {json.dumps(notif, ensure_ascii=False)}\n\n".encode("utf-8")
                        else:
                            await asyncio.sleep(0.1)
                except asyncio.CancelledError:
                    return

            return StreamingResponse(
                _local_mcp_sse(),
                media_type="text/event-stream",
                headers={"Cache-Control": "no-cache"},
            )

        # True streaming upstream GET /mcp SSE passthrough (never buffers full infinite stream!)
        fwd_headers = {"Accept": req_headers.get("accept", "text/event-stream")}
        for hk in ("mcp-session-id", "mcp-protocol-version", "authorization", "last-event-id"):
            if req_headers.get(hk):
                fwd_headers[hk] = req_headers[hk]

        client = await _get_http_client()
        upstream_cm = client.stream("GET", app.state.mcp_upstream_url, headers=fwd_headers)
        try:
            upstream_resp = await upstream_cm.__aenter__()
        except httpx.TimeoutException:
            return JSONResponse(status_code=504, content={"error": "Upstream MCP GET stream timed out"})
        except httpx.RequestError as exc:
            return JSONResponse(status_code=502, content={"error": f"Upstream MCP GET stream failed: {_safe_err(exc)}"})

        try:
            if 300 <= upstream_resp.status_code < 400:
                await upstream_cm.__aexit__(None, None, None)
                return JSONResponse(status_code=502, content={"error": _REDIRECT_BLOCKED_MSG})
            if upstream_resp.status_code >= 400:
                raw_err = await upstream_resp.aread()
                ctype = upstream_resp.headers.get("content-type", "application/json")
                status = upstream_resp.status_code
                await upstream_cm.__aexit__(None, None, None)
                return Response(content=raw_err, status_code=status, media_type=ctype)
        except Exception as exc:
            await upstream_cm.__aexit__(type(exc), exc, exc.__traceback__)
            if isinstance(exc, httpx.TimeoutException):
                return JSONResponse(status_code=504, content={"error": "Upstream MCP GET error read timed out"})
            if isinstance(exc, httpx.RequestError):
                return JSONResponse(status_code=502, content={"error": f"Upstream MCP GET error read failed: {_safe_err(exc)}"})
            raise

        resp_headers = {"Cache-Control": "no-cache"}
        if upstream_resp.headers.get("mcp-session-id"):
            resp_headers["Mcp-Session-Id"] = upstream_resp.headers["mcp-session-id"]

        async def _upstream_mcp_sse_stream() -> AsyncIterator[bytes]:
            try:
                async for chunk in upstream_resp.aiter_bytes():
                    if chunk:
                        yield chunk
            finally:
                await upstream_cm.__aexit__(None, None, None)

        return StreamingResponse(
            _upstream_mcp_sse_stream(),
            status_code=upstream_resp.status_code,
            media_type=upstream_resp.headers.get("content-type", "text/event-stream"),
            headers=resp_headers,
        )

    return app
