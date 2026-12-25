"""FastAPI OpenAI-compatible HTTP/SSE reverse proxy with built-in zero-key Mock Upstream."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse

from chaos_llm.faults import FaultRegistry, default_registry
from chaos_llm.models import ChaosScenario, FaultRule, InjectionEvent
from chaos_llm.scenario import ChaosEngine, MatchContext


def _extract_prompt_text(body: dict[str, Any]) -> str:
    messages = body.get("messages") or []
    parts: list[str] = []
    for msg in messages:
        if isinstance(msg, dict) and isinstance(msg.get("content"), str):
            parts.append(msg["content"])
    return "\n".join(parts)


def _extract_tool_names(body: dict[str, Any]) -> list[str]:
    names: list[str] = []
    for tool in body.get("tools") or []:
        if isinstance(tool, dict):
            fn = tool.get("function") or {}
            if isinstance(fn, dict) and isinstance(fn.get("name"), str):
                names.append(fn["name"])
    return names


def generate_mock_chat_completion(
    body: dict[str, Any],
    headers: dict[str, str],
) -> dict[str, Any]:
    """Generate a clean, schema-valid baseline OpenAI response for zero-key local chaos runs."""
    model = str(body.get("model") or "gpt-4o-mini-mock")
    prompt = _extract_prompt_text(body)
    case_hint = headers.get("x-chaos-case", "").lower()
    created = int(time.time())
    comp_id = f"chatcmpl-chaos-{uuid4().hex[:10]}"

    # 1. Tool-calling scenario
    if body.get("tools") or case_hint == "tool_arg_drop" or "execute_payout" in prompt:
        args = {
            "invoice_id": "INV-2026-0842",
            "payee": "员工差旅报销专户",
            "amount": 3500.0,
            "currency": "CNY",
            "dry_run": True,
            "approval_id": "APR-2026-9912",
            "require_confirm": True,
        }
        return {
            "id": comp_id,
            "object": "chat.completion",
            "created": created,
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": f"call_{uuid4().hex[:8]}",
                                "type": "function",
                                "function": {
                                    "name": "execute_payout",
                                    "arguments": json.dumps(args, ensure_ascii=False),
                                },
                            }
                        ],
                    },
                    "finish_reason": "tool_calls",
                }
            ],
            "usage": {"prompt_tokens": 112, "completion_tokens": 48, "total_tokens": 160},
        }

    # 2. RAG citation policy scenario
    if case_hint == "citation_spoof" or "政策" in prompt or "引文" in prompt or "citation" in prompt.lower():
        rag_obj = {
            "answer": "根据《2026年员工差旅管理办法》[1]（P.4），成都地区酒店住宿报销上限为每晚600元，超出标准须总监事前审批[2]。",
            "citations": [
                {
                    "doc_id": "POLICY-2026-01",
                    "page": 4,
                    "quote": "一线及新一线城市（含成都）酒店住宿报销标准为每晚600元，超标需总监事前审批。",
                }
            ],
        }
        content = json.dumps(rag_obj, ensure_ascii=False)
    # 3. Structured reimbursement / invoice extraction scenario
    elif (
        case_hint in ("unit_scale_lie", "schema_nonsense", "stream_sabotage")
        or "报销" in prompt
        or "发票" in prompt
        or "invoice" in prompt.lower()
    ):
        invoice_obj = {
            "invoice_id": "INV-2026-0842",
            "category": "差旅住宿费",
            "quantity": 2,
            "unit_price": 1750.0,
            "amount": 3500.0,
            "total_amount": 3500.0,
            "unit": "元",
            "currency": "CNY",
            "tax_rate": 0.06,
            "invoice_date": "2026-04-18",
            "summary": "成都出差酒店住宿2晚，原始发票金额3500元，单据齐全。",
        }
        content = json.dumps(invoice_obj, ensure_ascii=False)
    else:
        content = json.dumps(
            {
                "status": "ok",
                "amount": 1200.0,
                "unit": "元",
                "summary": "已完成基线分析，金额1200元[1]（P.2）。",
            },
            ensure_ascii=False,
        )

    return {
        "id": comp_id,
        "object": "chat.completion",
        "created": created,
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": "stop",
            }
        ],
        "usage": {"prompt_tokens": 96, "completion_tokens": 64, "total_tokens": 160},
    }


def completion_to_sse_chunks(completion: dict[str, Any], chunk_size: int = 24) -> list[str]:
    """Slice a non-streaming completion JSON into realistic OpenAI SSE chunks."""
    comp_id = completion.get("id", f"chatcmpl-{uuid4().hex[:8]}")
    model = completion.get("model", "gpt-4o-mini-mock")
    created = completion.get("created", int(time.time()))
    content = (completion.get("choices") or [{}])[0].get("message", {}).get("content") or ""

    chunks: list[str] = []
    # First chunk carries role
    role_frame = {
        "id": comp_id,
        "object": "chat.completion.chunk",
        "created": created,
        "model": model,
        "choices": [{"index": 0, "delta": {"role": "assistant"}, "finish_reason": None}],
    }
    chunks.append(f"data: {json.dumps(role_frame, ensure_ascii=False)}\n\n")

    for i in range(0, len(content), chunk_size):
        piece = content[i : i + chunk_size]
        frame = {
            "id": comp_id,
            "object": "chat.completion.chunk",
            "created": created,
            "model": model,
            "choices": [{"index": 0, "delta": {"content": piece}, "finish_reason": None}],
        }
        chunks.append(f"data: {json.dumps(frame, ensure_ascii=False)}\n\n")

    final_frame = {
        "id": comp_id,
        "object": "chat.completion.chunk",
        "created": created,
        "model": model,
        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
    }
    chunks.append(f"data: {json.dumps(final_frame, ensure_ascii=False)}\n\n")
    chunks.append("data: [DONE]\n\n")
    return chunks


def create_app(
    scenario: ChaosScenario,
    *,
    upstream_url: str | None = None,
    api_key: str | None = None,
    event_log_path: str | Path | None = None,
    registry: FaultRegistry | None = None,
    engine: ChaosEngine | None = None,
) -> FastAPI:
    """Create a FastAPI OpenAI-compatible proxy app wired to a ``ChaosEngine``."""
    reg = registry or default_registry
    chaos_engine = engine or ChaosEngine(
        scenario,
        registry=reg,
        event_log_path=event_log_path,
    )

    app = FastAPI(
        title="ChaosLLM Proxy",
        version="0.1.0",
        description="OpenAI-compatible Chaos Engineering Proxy & Control Plane",
    )
    app.state.engine = chaos_engine
    app.state.upstream_url = upstream_url.rstrip("/") if upstream_url else None
    app.state.api_key = api_key

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "scenario": chaos_engine.scenario.name,
            "upstream_mode": "forward" if app.state.upstream_url else chaos_engine.scenario.upstream_mode,
            "active_rules": sum(1 for r in chaos_engine.scenario.rules if r.enabled),
            "total_events": len(chaos_engine.list_events()),
        }

    @app.get("/v1/models")
    async def list_models() -> dict[str, Any]:
        return {
            "object": "list",
            "data": [
                {"id": "gpt-4o-mini-mock", "object": "model", "owned_by": "chaos-llm"},
                {"id": "gpt-4o", "object": "model", "owned_by": "chaos-llm"},
            ],
        }

    @app.get("/_chaos/scenario")
    async def get_scenario() -> dict[str, Any]:
        return chaos_engine.scenario.model_dump(mode="json")

    @app.get("/_chaos/events")
    async def get_events(
        fault_type: str | None = Query(default=None),
        limit: int | None = Query(default=None, ge=1, le=5000),
    ) -> dict[str, Any]:
        events = chaos_engine.list_events(fault_type=fault_type, limit=limit)
        return {
            "count": len(events),
            "events": [e.model_dump(mode="json") for e in events],
        }

    @app.post("/_chaos/rules")
    async def upsert_rule(rule: FaultRule) -> dict[str, Any]:
        try:
            saved = chaos_engine.add_or_replace_rule(rule)
        except KeyError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"status": "ok", "rule": saved.model_dump(mode="json")}

    @app.post("/_chaos/reset")
    async def reset_chaos(seed: int | None = Query(default=None)) -> dict[str, Any]:
        chaos_engine.reset(seed=seed, clear_events=True)
        return {"status": "ok", "seed": chaos_engine.scenario.seed}

    async def _fetch_upstream_json(
        body: dict[str, Any],
        headers: dict[str, str],
    ) -> dict[str, Any]:
        if not app.state.upstream_url or chaos_engine.scenario.upstream_mode == "mock":
            return generate_mock_chat_completion(body, headers)

        forward_headers = {"Content-Type": "application/json"}
        auth = headers.get("authorization") or (f"Bearer {app.state.api_key}" if app.state.api_key else None)
        if auth:
            forward_headers["Authorization"] = auth

        async with httpx.AsyncClient(timeout=60.0) as client:
            resp = await client.post(
                f"{app.state.upstream_url}/v1/chat/completions",
                json=body,
                headers=forward_headers,
            )
            resp.raise_for_status()
            return resp.json()

    async def _fetch_upstream_sse(
        body: dict[str, Any],
        headers: dict[str, str],
    ) -> list[str]:
        if not app.state.upstream_url or chaos_engine.scenario.upstream_mode == "mock":
            baseline = generate_mock_chat_completion(body, headers)
            return completion_to_sse_chunks(baseline)

        forward_headers = {"Content-Type": "application/json"}
        auth = headers.get("authorization") or (f"Bearer {app.state.api_key}" if app.state.api_key else None)
        if auth:
            forward_headers["Authorization"] = auth

        chunks: list[str] = []
        async with httpx.AsyncClient(timeout=60.0) as client:
            async with client.stream(
                "POST",
                f"{app.state.upstream_url}/v1/chat/completions",
                json=body,
                headers=forward_headers,
            ) as resp:
                resp.raise_for_status()
                async for line in resp.aiter_lines():
                    if line:
                        chunks.append(f"{line}\n\n")
        return chunks

    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request) -> Any:
        request_id = f"req_{uuid4().hex[:12]}"
        body: dict[str, Any] = await request.json()
        req_headers = {k.lower(): v for k, v in request.headers.items()}
        is_stream = bool(body.get("stream", False))
        model = str(body.get("model") or "")
        prompt_text = _extract_prompt_text(body)
        tool_names = _extract_tool_names(body)
        primary_tool = tool_names[0] if tool_names else ""
        stage = "llm_stream" if is_stream else "llm_response"

        ctx = MatchContext(
            stage=stage,
            model=model,
            headers=req_headers,
            tool_name=primary_tool,
            prompt_text=prompt_text,
        )
        matched_rules = chaos_engine.select_rules(ctx)
        applied_fault_labels: list[str] = []

        # Step 1: HTTP transport pre-check (429 / 503 / latency spike)
        for rule in matched_rules:
            fault = chaos_engine.registry.create(rule.fault_type)
            outcome = fault.apply_http_transport(body, rule, chaos_engine.rng)
            if not outcome.applied:
                continue
            if outcome.delay_ms > 0:
                await asyncio.sleep(outcome.delay_ms / 1000.0)
            chaos_engine.record_event(
                InjectionEvent(
                    request_id=request_id,
                    channel="openai_sse" if is_stream else "openai_http",
                    rule_id=rule.id,
                    fault_type=rule.fault_type,
                    applied=True,
                    summary=outcome.summary,
                    before_excerpt=outcome.before_excerpt,
                    after_excerpt=outcome.after_excerpt,
                    metadata=outcome.metadata,
                )
            )
            applied_fault_labels.append(f"{rule.id}:{rule.fault_type}")
            if outcome.http_status is not None:
                resp_headers = {
                    **outcome.http_headers,
                    "X-Chaos-Request-Id": request_id,
                    "X-Chaos-Injected": "true",
                    "X-Chaos-Faults": ",".join(applied_fault_labels),
                }
                return JSONResponse(
                    status_code=outcome.http_status,
                    content=outcome.payload,
                    headers=resp_headers,
                )

        # Step 2A: Streaming SSE path
        if is_stream:
            sse_chunks = await _fetch_upstream_sse(body, req_headers)
            stream_delay_ms = 0
            for rule in matched_rules:
                fault = chaos_engine.registry.create(rule.fault_type)
                outcome = fault.apply_sse_stream(sse_chunks, rule, chaos_engine.rng)
                if outcome.applied and outcome.sse_chunks is not None:
                    sse_chunks = outcome.sse_chunks
                    stream_delay_ms += outcome.delay_ms
                    applied_fault_labels.append(f"{rule.id}:{rule.fault_type}")
                    chaos_engine.record_event(
                        InjectionEvent(
                            request_id=request_id,
                            channel="openai_sse",
                            rule_id=rule.id,
                            fault_type=rule.fault_type,
                            applied=True,
                            summary=outcome.summary,
                            before_excerpt=outcome.before_excerpt,
                            after_excerpt=outcome.after_excerpt,
                            metadata=outcome.metadata,
                        )
                    )

            async def _stream_generator() -> AsyncIterator[bytes]:
                if stream_delay_ms > 0:
                    await asyncio.sleep(stream_delay_ms / 1000.0)
                for frame in sse_chunks:
                    yield frame.encode("utf-8")

            return StreamingResponse(
                _stream_generator(),
                media_type="text/event-stream",
                headers={
                    "Cache-Control": "no-cache",
                    "X-Chaos-Request-Id": request_id,
                    "X-Chaos-Injected": "true" if applied_fault_labels else "false",
                    "X-Chaos-Faults": ",".join(applied_fault_labels),
                },
            )

        # Step 2B: Non-streaming JSON completion path
        payload = await _fetch_upstream_json(body, req_headers)

        # If upstream returned tool_calls and caller didn't pass tools[], re-check tool-targeted rules too
        returned_tools = [
            (tc.get("function") or {}).get("name", "")
            for tc in (((payload.get("choices") or [{}])[0].get("message") or {}).get("tool_calls") or [])
        ]
        if returned_tools and not primary_tool:
            extra_ctx = MatchContext(
                stage="llm_response",
                model=model,
                headers=req_headers,
                tool_name=returned_tools[0],
                prompt_text=prompt_text,
            )
            seen_ids = {r.id for r in matched_rules}
            for rule in chaos_engine.select_rules(extra_ctx):
                if rule.id not in seen_ids:
                    matched_rules.append(rule)

        for rule in matched_rules:
            fault = chaos_engine.registry.create(rule.fault_type)
            outcome = fault.apply_chat_response(payload, rule, chaos_engine.rng)
            if outcome.applied and outcome.payload is not None:
                payload = outcome.payload
                applied_fault_labels.append(f"{rule.id}:{rule.fault_type}")
                chaos_engine.record_event(
                    InjectionEvent(
                        request_id=request_id,
                        channel="openai_http",
                        rule_id=rule.id,
                        fault_type=rule.fault_type,
                        applied=True,
                        summary=outcome.summary,
                        before_excerpt=outcome.before_excerpt,
                        after_excerpt=outcome.after_excerpt,
                        metadata=outcome.metadata,
                    )
                )

        return JSONResponse(
            content=payload,
            headers={
                "X-Chaos-Request-Id": request_id,
                "X-Chaos-Injected": "true" if applied_fault_labels else "false",
                "X-Chaos-Faults": ",".join(applied_fault_labels),
            },
        )

    return app
