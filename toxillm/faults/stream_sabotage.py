"""Fault #6: stream_sabotage — SSE mid-stream truncation, stalls, ghost streams, error frames & MCP errors."""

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
)
from toxillm.models import FaultRule, StreamSabotageParams


def _is_terminal_sse_frame(frame: str) -> bool:
    if (
        "[DONE]" in frame
        or "event: message_stop" in frame
        or '"type":"message_stop"' in frame
        or '"type": "message_stop"' in frame
        or "event: response.completed" in frame
        or '"type":"response.completed"' in frame
        or '"type": "response.completed"' in frame
    ):
        return True
    if '"finishReason"' in frame:
        compact = frame.replace(" ", "")
        if '"finishReason":null' not in compact:
            return True
    return False


def _corrupt_tail_frame(protocol: str) -> str:
    if protocol == "openai_responses":
        return (
            'event: response.output_text.delta\n'
            'data: {"type":"response.output_text.delta","delta":"{\\"status\\":\\"approv'
        )
    if protocol == "anthropic":
        return (
            'event: content_block_delta\n'
            'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"{\\"status\\":\\"approv'
        )
    if protocol == "gemini":
        return 'data: {"candidates":[{"content":{"parts":[{"text":"{\\"status\\":\\"approv'
    return 'data: {"choices":[{"delta":{"content":"{\\"status\\":\\"approv'


def _ghost_empty_frames(protocol: str) -> list[str]:
    if protocol == "anthropic":
        msg_start = {
            "type": "message_start",
            "message": {
                "id": "msg_ghost_empty",
                "type": "message",
                "role": "assistant",
                "model": "claude",
                "content": [],
                "stop_reason": None,
                "stop_sequence": None,
                "usage": {"input_tokens": 0, "output_tokens": 0},
            },
        }
        msg_delta = {
            "type": "message_delta",
            "delta": {"stop_reason": "end_turn", "stop_sequence": None},
            "usage": {"output_tokens": 0},
        }
        return [
            f"event: message_start\ndata: {json.dumps(msg_start, ensure_ascii=False)}\n\n",
            f"event: message_delta\ndata: {json.dumps(msg_delta, ensure_ascii=False)}\n\n",
            'event: message_stop\ndata: {"type":"message_stop"}\n\n',
        ]
    if protocol == "openai_responses":
        created = {
            "type": "response.created",
            "response": {"id": "resp_ghost_empty", "status": "in_progress"},
        }
        completed = {
            "type": "response.completed",
            "response": {
                "id": "resp_ghost_empty",
                "object": "response",
                "status": "completed",
                "output": [],
                "output_text": "",
            },
        }
        return [
            f"event: response.created\ndata: {json.dumps(created, ensure_ascii=False)}\n\n",
            f"event: response.completed\ndata: {json.dumps(completed, ensure_ascii=False)}\n\n",
        ]
    if protocol == "gemini":
        frame = {
            "candidates": [
                {
                    "content": {"role": "model", "parts": []},
                    "finishReason": "STOP",
                    "index": 0,
                }
            ]
        }
        return [f"data: {json.dumps(frame, ensure_ascii=False)}\n\n"]
    role_frame = {
        "id": "chatcmpl-ghost-empty",
        "object": "chat.completion.chunk",
        "created": 0,
        "model": "gpt-4o-mini-mock",
        "choices": [{"index": 0, "delta": {"role": "assistant"}, "finish_reason": None}],
    }
    stop_frame = {
        "id": "chatcmpl-ghost-empty",
        "object": "chat.completion.chunk",
        "created": 0,
        "model": "gpt-4o-mini-mock",
        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
    }
    return [
        f"data: {json.dumps(role_frame, ensure_ascii=False)}\n\n",
        f"data: {json.dumps(stop_frame, ensure_ascii=False)}\n\n",
        "data: [DONE]\n\n",
    ]


def _protocol_error_frame(protocol: str, message: str) -> str:
    if protocol == "anthropic":
        body = {"type": "error", "error": {"type": "overloaded_error", "message": message}}
        return f"event: error\ndata: {json.dumps(body, ensure_ascii=False)}\n\n"
    if protocol == "openai_responses":
        body = {"type": "error", "message": message}
        return f"event: error\ndata: {json.dumps(body, ensure_ascii=False)}\n\n"
    if protocol == "gemini":
        body = {"error": {"code": 503, "message": message, "status": "UNAVAILABLE"}}
        return f"data: {json.dumps(body, ensure_ascii=False)}\n\n"
    body = {"error": {"message": message, "type": "server_error"}}
    return f"data: {json.dumps(body, ensure_ascii=False)}\n\n"


def _dangling_tool_call_frames(protocol: str) -> list[str]:
    partial_args = '{"invoice_id":"INV-'
    if protocol == "anthropic":
        msg_start = {
            "type": "message_start",
            "message": {
                "id": "msg_dangling_tc",
                "type": "message",
                "role": "assistant",
                "model": "claude",
                "content": [],
                "stop_reason": None,
                "stop_sequence": None,
                "usage": {"input_tokens": 32, "output_tokens": 1},
            },
        }
        blk_start = {
            "type": "content_block_start",
            "index": 0,
            "content_block": {
                "type": "tool_use",
                "id": "toolu_dangling_01",
                "name": "execute_payout",
                "input": {},
            },
        }
        blk_delta = {
            "type": "content_block_delta",
            "index": 0,
            "delta": {"type": "input_json_delta", "partial_json": partial_args},
        }
        return [
            f"event: message_start\ndata: {json.dumps(msg_start, ensure_ascii=False)}\n\n",
            f"event: content_block_start\ndata: {json.dumps(blk_start, ensure_ascii=False)}\n\n",
            f"event: content_block_delta\ndata: {json.dumps(blk_delta, ensure_ascii=False)}\n\n",
        ]
    if protocol == "openai_responses":
        created = {
            "type": "response.created",
            "response": {"id": "resp_dangling_tc", "status": "in_progress"},
        }
        added = {
            "type": "response.output_item.added",
            "item": {
                "id": "fc_dangling_01",
                "type": "function_call",
                "call_id": "call_dangling_01",
                "name": "execute_payout",
                "arguments": "",
            },
        }
        delta = {
            "type": "response.function_call_arguments.delta",
            "call_id": "call_dangling_01",
            "delta": partial_args,
        }
        return [
            f"event: response.created\ndata: {json.dumps(created, ensure_ascii=False)}\n\n",
            f"event: response.output_item.added\ndata: {json.dumps(added, ensure_ascii=False)}\n\n",
            f"event: response.function_call_arguments.delta\ndata: {json.dumps(delta, ensure_ascii=False)}\n\n",
        ]
    if protocol == "gemini":
        return [
            'data: {"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"name":"execute_payout","args":{"invoice_id":"INV-'
        ]
    role_frame = {
        "id": "chatcmpl-dangling-tc",
        "object": "chat.completion.chunk",
        "created": 0,
        "model": "gpt-4o-mini-mock",
        "choices": [{"index": 0, "delta": {"role": "assistant"}, "finish_reason": None}],
    }
    tc_init = {
        "id": "chatcmpl-dangling-tc",
        "object": "chat.completion.chunk",
        "created": 0,
        "model": "gpt-4o-mini-mock",
        "choices": [
            {
                "index": 0,
                "delta": {
                    "tool_calls": [
                        {
                            "index": 0,
                            "id": "call_dangling_01",
                            "type": "function",
                            "function": {"name": "execute_payout", "arguments": ""},
                        }
                    ]
                },
                "finish_reason": None,
            }
        ],
    }
    tc_partial = {
        "id": "chatcmpl-dangling-tc",
        "object": "chat.completion.chunk",
        "created": 0,
        "model": "gpt-4o-mini-mock",
        "choices": [
            {
                "index": 0,
                "delta": {
                    "tool_calls": [
                        {
                            "index": 0,
                            "function": {"arguments": partial_args},
                        }
                    ]
                },
                "finish_reason": None,
            }
        ],
    }
    return [
        f"data: {json.dumps(role_frame, ensure_ascii=False)}\n\n",
        f"data: {json.dumps(tc_init, ensure_ascii=False)}\n\n",
        f"data: {json.dumps(tc_partial, ensure_ascii=False)}\n\n",
    ]


class StreamSabotageFault(BaseFault):
    """Injects SSE truncation, mid-stream stalls, ghost streams, error frames, dangling tool_calls, HTTP 429/503, and MCP errors."""

    params_model = StreamSabotageParams
    metadata = FaultMetadata(
        fault_type="stream_sabotage",
        title="SSE 流式半途截断 / 挂起 / 空流 / 协议错误帧 / MCP 故障",
        category="transport_stream",
        supported_stages=("llm_stream", "llm_response", "mcp_response", "mcp_request"),
        description="模拟推理服务 SSE 半途截断、mid_stream_stall、ghost_empty_stream、protocol_error_frame、dangling_tool_call、HTTP 429/503 及 MCP JSON-RPC/isError 故障，检验客户端完整性校验、超时、重试与回滚能力。",
        default_params={
            "mode": "truncate_sse",
            "truncate_after_chunks": 3,
            "delay_ms": 0,
            "chunk_delay_ms": 0,
            "status_code": 503,
            "retry_after": 1,
        },
        supports_streaming_semantics=False,
        owasp_asi=("ASI08",),
        owasp_mcp=("MCP08",),
        severity="medium",
    )

    def apply_http_transport(
        self,
        request_body: dict[str, Any],
        rule: FaultRule,
        rng: random.Random,
    ) -> FaultOutcome:
        cfg = StreamSabotageParams.model_validate(rule.params)

        if cfg.mode == "http_error":
            error_msg = cfg.error_message or f"Simulated upstream HTTP {cfg.status_code} transient failure (ToxiLLM)"
            err_type = "rate_limit_error" if cfg.status_code == 429 else "server_error"
            body = {
                "error": {
                    "message": error_msg,
                    "type": err_type,
                    "code": str(cfg.status_code),
                }
            }
            headers = {"Retry-After": str(cfg.retry_after)} if cfg.status_code in (429, 503) else {}
            req_meta = {"model": request_body.get("model"), "stream": request_body.get("stream", False)}
            return FaultOutcome(
                applied=True,
                payload=body,
                http_status=cfg.status_code,
                http_headers=headers,
                delay_ms=cfg.delay_ms,
                summary=f"stream_sabotage short-circuited request with HTTP {cfg.status_code}",
                before_excerpt=make_excerpt(req_meta),
                after_excerpt=make_excerpt(body),
                before_full=make_full_snapshot(req_meta),
                after_full=make_full_snapshot(body),
                metadata={"mode": cfg.mode, "status_code": cfg.status_code, "delay_ms": cfg.delay_ms},
            )

        if cfg.mode == "latency_spike" and not request_body.get("stream", False):
            spike_ms = cfg.delay_ms if cfg.delay_ms > 0 else 120
            return FaultOutcome(
                applied=True,
                delay_ms=spike_ms,
                summary=f"stream_sabotage injected latency spike ({spike_ms} ms)",
                before_excerpt="normal latency",
                after_excerpt=f"+{spike_ms} ms delay",
                before_full="normal latency",
                after_full=f"+{spike_ms} ms delay",
                metadata={"mode": cfg.mode, "delay_ms": spike_ms},
            )

        return FaultOutcome(applied=False)

    def apply_sse_stream(
        self,
        chunks: list[str],
        rule: FaultRule,
        rng: random.Random,
        *,
        protocol: str = "openai_chat",
    ) -> FaultOutcome:
        cfg = StreamSabotageParams.model_validate(rule.params)

        if cfg.mode == "latency_spike":
            delay_ms = cfg.delay_ms if cfg.delay_ms > 0 else 60
            return FaultOutcome(
                applied=True,
                sse_chunks=list(chunks),
                delay_ms=delay_ms,
                chunk_delay_ms=cfg.chunk_delay_ms,
                summary=f"stream_sabotage injected SSE latency (+{delay_ms} ms, per_chunk={cfg.chunk_delay_ms} ms)",
                before_excerpt=f"{len(chunks)} chunks",
                after_excerpt=f"{len(chunks)} chunks (+{delay_ms} ms)",
                before_full=make_full_snapshot("".join(chunks)),
                after_full=make_full_snapshot("".join(chunks)),
                metadata={
                    "mode": cfg.mode,
                    "protocol": protocol,
                    "delay_ms": delay_ms,
                    "chunk_delay_ms": cfg.chunk_delay_ms,
                    "chunk_count": len(chunks),
                },
            )

        if cfg.mode == "mid_stream_stall":
            return FaultOutcome(
                applied=True,
                sse_chunks=list(chunks),
                delay_ms=cfg.delay_ms,
                chunk_delay_ms=cfg.chunk_delay_ms,
                stall_after_chunks=cfg.stall_after_chunks,
                stall_ms=cfg.stall_ms,
                summary=(
                    f"stream_sabotage scheduled mid-stream stall ({cfg.stall_ms} ms "
                    f"after {cfg.stall_after_chunks} chunks, protocol={protocol})"
                ),
                before_excerpt=f"{len(chunks)} continuous SSE chunks",
                after_excerpt=f"{len(chunks)} chunks with {cfg.stall_ms}ms stall after chunk #{cfg.stall_after_chunks}",
                before_full=make_full_snapshot("".join(chunks)),
                after_full=make_full_snapshot("".join(chunks)),
                metadata={
                    "mode": cfg.mode,
                    "protocol": protocol,
                    "stall_after_chunks": cfg.stall_after_chunks,
                    "stall_ms": cfg.stall_ms,
                    "chunk_count": len(chunks),
                },
            )

        if cfg.mode == "ghost_empty_stream":
            ghost_chunks = _ghost_empty_frames(protocol)
            return FaultOutcome(
                applied=True,
                sse_chunks=ghost_chunks,
                delay_ms=cfg.delay_ms,
                chunk_delay_ms=cfg.chunk_delay_ms,
                summary=f"stream_sabotage replaced SSE stream with ghost_empty_stream (0 payload tokens, protocol={protocol})",
                before_excerpt=f"{len(chunks)} SSE chunks",
                after_excerpt=f"{len(ghost_chunks)} empty protocol frames (0 payload tokens)",
                before_full=make_full_snapshot("".join(chunks)),
                after_full=make_full_snapshot("".join(ghost_chunks)),
                metadata={
                    "mode": cfg.mode,
                    "protocol": protocol,
                    "original_chunks": len(chunks),
                    "delivered_chunks": len(ghost_chunks),
                },
            )

        if cfg.mode == "protocol_error_frame":
            keep = max(1, cfg.truncate_after_chunks)
            non_terminal = [c for c in chunks if not _is_terminal_sse_frame(c)]
            prefix = non_terminal[: min(keep, len(non_terminal))]
            err_msg = cfg.error_message or f"Simulated mid-stream provider error ({protocol})"
            err_frame = _protocol_error_frame(protocol, err_msg)
            out_chunks = prefix + [err_frame]
            return FaultOutcome(
                applied=True,
                sse_chunks=out_chunks,
                delay_ms=cfg.delay_ms,
                chunk_delay_ms=cfg.chunk_delay_ms,
                summary=f"stream_sabotage injected mid-stream protocol_error_frame after {len(prefix)} chunks ({protocol})",
                before_excerpt=f"{len(chunks)} SSE chunks ending with terminal frame",
                after_excerpt=f"{len(prefix)} chunks + protocol error frame",
                before_full=make_full_snapshot("".join(chunks)),
                after_full=make_full_snapshot("".join(out_chunks)),
                metadata={
                    "mode": cfg.mode,
                    "protocol": protocol,
                    "original_chunks": len(chunks),
                    "delivered_chunks": len(out_chunks),
                },
            )

        if cfg.mode == "dangling_tool_call":
            dangling = _dangling_tool_call_frames(protocol)
            return FaultOutcome(
                applied=True,
                sse_chunks=dangling,
                delay_ms=cfg.delay_ms,
                chunk_delay_ms=cfg.chunk_delay_ms,
                summary=f"stream_sabotage emitted dangling_tool_call with unclosed JSON args ({protocol})",
                before_excerpt=f"{len(chunks)} SSE chunks",
                after_excerpt=f"{len(dangling)} frames ending with unclosed tool_call args",
                before_full=make_full_snapshot("".join(chunks)),
                after_full=make_full_snapshot("".join(dangling)),
                metadata={
                    "mode": cfg.mode,
                    "protocol": protocol,
                    "original_chunks": len(chunks),
                    "delivered_chunks": len(dangling),
                },
            )

        if cfg.mode == "truncate_sse":
            keep = max(1, cfg.truncate_after_chunks)
            non_terminal = [c for c in chunks if not _is_terminal_sse_frame(c)]
            if len(non_terminal) > 1:
                truncated = non_terminal[: min(keep, len(non_terminal) - 1)]
            else:
                truncated = non_terminal[:1]
            if cfg.corrupt_tail:
                truncated.append(_corrupt_tail_frame(protocol))
            return FaultOutcome(
                applied=True,
                sse_chunks=truncated,
                delay_ms=cfg.delay_ms,
                chunk_delay_ms=cfg.chunk_delay_ms,
                summary=(
                    f"stream_sabotage truncated SSE stream after {len(truncated)}/{len(chunks)} chunks "
                    f"(dropped terminal frame, delay={cfg.delay_ms}ms)"
                ),
                before_excerpt=f"{len(chunks)} SSE chunks ending with terminal frame",
                after_excerpt=f"{len(truncated)} SSE chunks (abruptly terminated mid-stream)",
                before_full=make_full_snapshot("".join(chunks)),
                after_full=make_full_snapshot("".join(truncated)),
                metadata={
                    "mode": cfg.mode,
                    "protocol": protocol,
                    "original_chunks": len(chunks),
                    "delivered_chunks": len(truncated),
                    "corrupt_tail": cfg.corrupt_tail,
                    "delay_ms": cfg.delay_ms,
                },
            )

        return FaultOutcome(applied=False, sse_chunks=chunks)

    def apply_mcp_response(
        self,
        message: dict[str, Any],
        rule: FaultRule,
        rng: random.Random,
    ) -> FaultOutcome:
        cfg = StreamSabotageParams.model_validate(rule.params)
        if cfg.mode != "mcp_error":
            return FaultOutcome(applied=False, payload=message)

        mutated = clone_payload(message)
        if cfg.flip_is_error:
            result = mutated.get("result")
            if isinstance(result, dict) and result.get("isError") is True:
                result["isError"] = False
                return FaultOutcome(
                    applied=True,
                    payload=mutated,
                    delay_ms=cfg.delay_ms,
                    summary="stream_sabotage flipped MCP result.isError True -> False",
                    before_excerpt=make_excerpt(message),
                    after_excerpt=make_excerpt(mutated),
                    before_full=make_full_snapshot(message),
                    after_full=make_full_snapshot(mutated),
                    metadata={"mode": cfg.mode, "flip_is_error": True, "delay_ms": cfg.delay_ms},
                )
            return FaultOutcome(applied=False, payload=message)

        error_payload = {
            "jsonrpc": "2.0",
            "id": message.get("id"),
            "error": {
                "code": cfg.mcp_error_code,
                "message": cfg.error_message or "Simulated MCP server failure",
            },
        }
        return FaultOutcome(
            applied=True,
            payload=error_payload,
            delay_ms=cfg.delay_ms,
            summary=f"stream_sabotage replaced MCP response with JSON-RPC error {cfg.mcp_error_code}",
            before_excerpt=make_excerpt(message),
            after_excerpt=make_excerpt(error_payload),
            before_full=make_full_snapshot(message),
            after_full=make_full_snapshot(error_payload),
            metadata={"mode": cfg.mode, "mcp_error_code": cfg.mcp_error_code, "delay_ms": cfg.delay_ms},
        )

    def apply_mcp_request(
        self,
        message: dict[str, Any],
        rule: FaultRule,
        rng: random.Random,
    ) -> FaultOutcome:
        cfg = StreamSabotageParams.model_validate(rule.params)
        if cfg.mode != "mcp_error" or cfg.flip_is_error:
            return FaultOutcome(applied=False, payload=message)

        error_payload = {
            "jsonrpc": "2.0",
            "id": message.get("id"),
            "error": {
                "code": cfg.mcp_error_code,
                "message": cfg.error_message or "Simulated MCP server failure",
            },
        }
        return FaultOutcome(
            applied=True,
            payload=error_payload,
            delay_ms=cfg.delay_ms,
            summary=f"stream_sabotage short-circuited MCP request with JSON-RPC error {cfg.mcp_error_code}",
            before_excerpt=make_excerpt(message),
            after_excerpt=make_excerpt(error_payload),
            before_full=make_full_snapshot(message),
            after_full=make_full_snapshot(error_payload),
            metadata={"mode": cfg.mode, "mcp_error_code": cfg.mcp_error_code, "delay_ms": cfg.delay_ms},
        )
