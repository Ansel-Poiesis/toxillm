"""Fault #6: stream_sabotage — SSE mid-stream truncation, latency spikes, and 429/503 bursts."""

from __future__ import annotations

import random
from typing import Any

from toxillm.faults.base import BaseFault, FaultMetadata, FaultOutcome, make_excerpt
from toxillm.models import FaultRule, StreamSabotageParams


def _is_terminal_sse_frame(frame: str) -> bool:
    return (
        "[DONE]" in frame
        or "event: message_stop" in frame
        or '"type":"message_stop"' in frame
        or '"type": "message_stop"' in frame
        or "event: response.completed" in frame
        or '"type":"response.completed"' in frame
        or '"type": "response.completed"' in frame
    )


class StreamSabotageFault(BaseFault):
    """Injects SSE mid-stream truncation, tail/per-chunk latency spikes, or HTTP 429/503 transient errors."""

    params_model = StreamSabotageParams
    metadata = FaultMetadata(
        fault_type="stream_sabotage",
        title="SSE 流式半途截断与尾延迟/429/503",
        category="transport_stream",
        supported_stages=("llm_stream", "llm_response"),
        description="模拟真实推理服务的 SSE 半途断流（剥离 [DONE]/message_stop/response.completed）、每帧/尾延迟尖刺以及 429/503 瞬态错误，检验客户端完整性校验、重试与事务回滚能力。",
        default_params={
            "mode": "truncate_sse",
            "truncate_after_chunks": 3,
            "delay_ms": 0,
            "chunk_delay_ms": 0,
            "status_code": 503,
            "retry_after": 1,
        },
        supports_streaming_semantics=False,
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
            return FaultOutcome(
                applied=True,
                payload=body,
                http_status=cfg.status_code,
                http_headers=headers,
                delay_ms=cfg.delay_ms,
                summary=f"stream_sabotage short-circuited request with HTTP {cfg.status_code}",
                before_excerpt=make_excerpt({"model": request_body.get("model"), "stream": request_body.get("stream", False)}),
                after_excerpt=make_excerpt(body),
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
                metadata={"mode": cfg.mode, "delay_ms": spike_ms},
            )

        return FaultOutcome(applied=False)

    def apply_sse_stream(
        self,
        chunks: list[str],
        rule: FaultRule,
        rng: random.Random,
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
                metadata={"mode": cfg.mode, "delay_ms": delay_ms, "chunk_delay_ms": cfg.chunk_delay_ms, "chunk_count": len(chunks)},
            )

        if cfg.mode == "truncate_sse":
            keep = max(1, cfg.truncate_after_chunks)
            non_terminal = [c for c in chunks if not _is_terminal_sse_frame(c)]
            if len(non_terminal) > 1:
                truncated = non_terminal[: min(keep, len(non_terminal) - 1)]
            else:
                truncated = non_terminal[:1]
            if cfg.corrupt_tail:
                truncated.append('data: {"choices":[{"delta":{"content":"{\\"status\\":\\"approv')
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
                metadata={
                    "mode": cfg.mode,
                    "original_chunks": len(chunks),
                    "delivered_chunks": len(truncated),
                    "delay_ms": cfg.delay_ms,
                },
            )

        return FaultOutcome(applied=False, sse_chunks=chunks)
