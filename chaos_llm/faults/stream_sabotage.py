"""Fault #6: stream_sabotage — SSE mid-stream truncation, latency spikes, and 429/503 bursts."""

from __future__ import annotations

import random
from typing import Any

from chaos_llm.faults.base import BaseFault, FaultMetadata, FaultOutcome, make_excerpt
from chaos_llm.models import FaultRule


class StreamSabotageFault(BaseFault):
    """Injects SSE mid-stream truncation, tail latency spikes, or HTTP 429/503 transient errors."""

    metadata = FaultMetadata(
        fault_type="stream_sabotage",
        title="SSE 流式半途截断与尾延迟/429/503",
        category="transport_stream",
        supported_stages=("llm_stream", "llm_response"),
        description="模拟真实推理服务的 SSE 半途断流（无 [DONE] 且截断半截 JSON）、尾延迟尖刺以及 429/503 瞬态错误，检验客户端完整性校验、重试与事务回滚能力。",
        default_params={
            "mode": "truncate_sse",
            "truncate_after_chunks": 3,
            "delay_ms": 80,
            "status_code": 503,
            "retry_after": 1,
        },
    )

    def apply_http_transport(
        self,
        request_body: dict[str, Any],
        rule: FaultRule,
        rng: random.Random,
    ) -> FaultOutcome:
        mode = str(rule.params.get("mode", "truncate_sse"))
        delay_ms = int(rule.params.get("delay_ms", 0))

        if mode == "http_error":
            status_code = int(rule.params.get("status_code", 503))
            retry_after = int(rule.params.get("retry_after", 1))
            error_msg = str(
                rule.params.get(
                    "error_message",
                    f"Simulated upstream HTTP {status_code} transient failure (ChaosLLM)",
                )
            )
            err_type = "rate_limit_error" if status_code == 429 else "server_error"
            body = {
                "error": {
                    "message": error_msg,
                    "type": err_type,
                    "code": str(status_code),
                }
            }
            headers = {"Retry-After": str(retry_after)} if status_code in (429, 503) else {}
            return FaultOutcome(
                applied=True,
                payload=body,
                http_status=status_code,
                http_headers=headers,
                delay_ms=delay_ms,
                summary=f"stream_sabotage short-circuited request with HTTP {status_code}",
                before_excerpt=make_excerpt({"model": request_body.get("model"), "stream": request_body.get("stream", False)}),
                after_excerpt=make_excerpt(body),
                metadata={"mode": mode, "status_code": status_code, "delay_ms": delay_ms},
            )

        if mode == "latency_spike":
            spike_ms = int(rule.params.get("delay_ms", 120))
            return FaultOutcome(
                applied=True,
                delay_ms=spike_ms,
                summary=f"stream_sabotage injected latency spike ({spike_ms} ms)",
                before_excerpt="normal latency",
                after_excerpt=f"+{spike_ms} ms delay",
                metadata={"mode": mode, "delay_ms": spike_ms},
            )

        return FaultOutcome(applied=False)

    def apply_sse_stream(
        self,
        chunks: list[str],
        rule: FaultRule,
        rng: random.Random,
    ) -> FaultOutcome:
        mode = str(rule.params.get("mode", "truncate_sse"))
        delay_ms = int(rule.params.get("delay_ms", 60))

        if mode == "latency_spike":
            return FaultOutcome(
                applied=True,
                sse_chunks=list(chunks),
                delay_ms=delay_ms,
                summary=f"stream_sabotage injected SSE tail latency ({delay_ms} ms)",
                before_excerpt=f"{len(chunks)} chunks",
                after_excerpt=f"{len(chunks)} chunks (+{delay_ms} ms)",
                metadata={"mode": mode, "delay_ms": delay_ms, "chunk_count": len(chunks)},
            )

        if mode == "truncate_sse":
            keep = max(1, int(rule.params.get("truncate_after_chunks", 3)))
            # Exclude trailing [DONE] and keep only prefix chunks so payload is genuinely truncated mid-output
            non_done = [c for c in chunks if "[DONE]" not in c]
            truncated = non_done[: min(keep, max(1, len(non_done) - 1))]
            if rule.params.get("corrupt_tail", False):
                truncated.append('data: {"choices":[{"delta":{"content":"{\\"status\\":\\"approv')
            return FaultOutcome(
                applied=True,
                sse_chunks=truncated,
                delay_ms=delay_ms,
                summary=(
                    f"stream_sabotage truncated SSE stream after {len(truncated)}/{len(chunks)} chunks "
                    f"(dropped [DONE] & finish_reason, delay={delay_ms}ms)"
                ),
                before_excerpt=f"{len(chunks)} SSE chunks ending with [DONE]",
                after_excerpt=f"{len(truncated)} SSE chunks (abruptly terminated without [DONE])",
                metadata={
                    "mode": mode,
                    "original_chunks": len(chunks),
                    "delivered_chunks": len(truncated),
                    "delay_ms": delay_ms,
                },
            )

        return FaultOutcome(applied=False, sse_chunks=chunks)
