"""Comprehensive v3.0.0 tests for 4-protocol reasoning-safe adapters, SSE, MCP Batch/GET streaming,
zero-trust security hardening, redaction, upstream resilience, live workbench endpoints, VCR, and atomic traces.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import json
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
import uvicorn
from fastapi import FastAPI
from fastapi.responses import StreamingResponse
from fastapi.testclient import TestClient

from toxillm.cassette import VCRCassette, compute_request_fingerprint
from toxillm.models import ChaosScenario, FaultRule, InjectionEvent
from toxillm.protocols import (
    SSELineParser,
    anthropic_sse_to_normalized_chat,
    anthropic_to_normalized_chat,
    anthropic_to_sse_chunks,
    completion_to_sse_chunks,
    corrupt_tail_frame,
    extract_prompt_text,
    extract_tool_names,
    gemini_sse_to_normalized_chat,
    gemini_to_normalized_chat,
    gemini_to_sse_chunks,
    iter_sse_events_from_lines,
    normalized_chat_to_anthropic,
    normalized_chat_to_gemini,
    normalized_chat_to_responses,
    parse_sse_frame,
    responses_sse_to_normalized_chat,
    responses_to_normalized_chat,
    responses_to_sse_chunks,
    sse_chunks_to_chat_completion,
)
from toxillm.proxy import __version__ as proxy_version
from toxillm.proxy import create_app
from toxillm.scenario import ChaosEngine
from toxillm.sdk import toxi_session
from toxillm.trace_recorder import ChaosTraceRecorder


def _synth_openai_key() -> str:
    return "sk-" + "proj-" + "SyntheticKey9876543210abcdef"


def _synth_gemini_key() -> str:
    return "AIza" + "SySyntheticGeminiTestKey1234567890abcdef"


def _synth_github_token() -> str:
    return "ghp_" + "SyntheticGithubToken0123456789abcdef"


def _start_local_uvicorn(sub_app: FastAPI) -> tuple[int, uvicorn.Server, threading.Thread]:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    cfg = uvicorn.Config(sub_app, host="127.0.0.1", port=port, log_level="error", access_log=False)
    srv = uvicorn.Server(cfg)
    srv.install_signal_handlers = lambda: None  # type: ignore[method-assign]
    thread = threading.Thread(target=srv.run, daemon=True)
    thread.start()
    deadline = time.perf_counter() + 5.0
    while time.perf_counter() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return port, srv, thread
        except OSError:
            time.sleep(0.03)
    raise RuntimeError(f"Local uvicorn server failed to start on port {port}")


class TestV3ProtocolsReasoningAndSSE(unittest.TestCase):
    def test_proxy_version_is_3_0_0(self) -> None:
        self.assertEqual(proxy_version, "3.0.0")

    def test_gemini_json_and_sse_roundtrip_with_thought_signatures_and_usage(self) -> None:
        raw_gemini = {
            "responseId": "gem_resp_001",
            "modelVersion": "gemini-2.5-pro",
            "candidates": [
                {
                    "index": 0,
                    "finishReason": "STOP",
                    "content": {
                        "role": "model",
                        "parts": [
                            {
                                "thought": True,
                                "text": "Checking travel cap before payout.",
                                "thoughtSignature": "sig_thought_999",
                            },
                            {
                                "text": json.dumps({"amount": 3500.0, "unit": "元"}, ensure_ascii=False),
                                "thoughtSignature": "sig_text_111",
                            },
                            {
                                "functionCall": {
                                    "name": "execute_payout",
                                    "args": {"amount": 3500.0, "dry_run": True, "approval_id": "APR-1"},
                                },
                                "thoughtSignature": "sig_fc_777",
                            },
                        ],
                    },
                }
            ],
            "usageMetadata": {
                "promptTokenCount": 120,
                "candidatesTokenCount": 45,
                "totalTokenCount": 165,
                "cachedContentTokenCount": 80,
                "thoughtsTokenCount": 25,
            },
        }

        norm = gemini_to_normalized_chat(raw_gemini)
        msg = norm["choices"][0]["message"]
        self.assertEqual(msg["reasoning_content"], "Checking travel cap before payout.")
        self.assertEqual(json.loads(msg["content"])["amount"], 3500.0)
        self.assertEqual(msg["tool_calls"][0]["function"]["name"], "execute_payout")
        self.assertEqual(norm["usage"]["prompt_tokens_details"]["cached_tokens"], 80)
        self.assertEqual(norm["usage"]["completion_tokens_details"]["reasoning_tokens"], 25)

        # Simulate semantic mutation on content and tool_calls while preserving envelope
        msg["content"] = json.dumps({"amount": 35000000.0, "unit": "万元"}, ensure_ascii=False)
        msg["tool_calls"][0]["function"]["arguments"] = json.dumps({"amount": 3500.0})

        rebuilt = normalized_chat_to_gemini(norm, template=raw_gemini)
        parts = rebuilt["candidates"][0]["content"]["parts"]
        self.assertEqual(parts[0]["thought"], True)
        self.assertEqual(parts[0]["thoughtSignature"], "sig_thought_999")
        self.assertEqual(json.loads(parts[1]["text"])["amount"], 35000000.0)
        self.assertEqual(parts[1]["thoughtSignature"], "sig_text_111")
        self.assertEqual(parts[2]["functionCall"]["name"], "execute_payout")
        self.assertNotIn("dry_run", parts[2]["functionCall"]["args"])
        self.assertEqual(parts[2]["thoughtSignature"], "sig_fc_777")
        self.assertEqual(rebuilt["usageMetadata"]["cachedContentTokenCount"], 80)

        # SSE round-trip preserves thoughtSignature and usageMetadata
        sse_frames = gemini_to_sse_chunks(rebuilt, chunk_size=12)
        self.assertGreaterEqual(len(sse_frames), 4)
        sse_norm = gemini_sse_to_normalized_chat(sse_frames)
        sse_rebuilt = normalized_chat_to_gemini(sse_norm)
        sse_parts = sse_rebuilt["candidates"][0]["content"]["parts"]
        self.assertEqual(sse_parts[0]["thoughtSignature"], "sig_thought_999")
        self.assertEqual(sse_parts[2]["thoughtSignature"], "sig_fc_777")
        self.assertEqual(sse_rebuilt["usageMetadata"]["thoughtsTokenCount"], 25)

    def test_gemini_prompt_tool_extraction_and_proxy_routes(self) -> None:
        gem_req = {
            "systemInstruction": {"parts": [{"text": "你是企业财务审核助手"}]},
            "contents": [{"role": "user", "parts": [{"text": "请解析报销发票金额"}]}],
            "tools": [{"functionDeclarations": [{"name": "execute_payout", "parameters": {"type": "object"}}]}],
        }
        self.assertIn("财务审核", extract_prompt_text(gem_req, protocol="gemini"))
        self.assertIn("报销发票", extract_prompt_text(gem_req, protocol="gemini"))
        self.assertEqual(extract_tool_names(gem_req, protocol="gemini"), ["execute_payout"])

        scenario = ChaosScenario(
            name="gemini-proxy",
            seed=7,
            rules=[
                FaultRule(
                    id="gem-lie",
                    fault_type="unit_scale_lie",
                    target_stage="llm_response",
                    match_model="gemini-2.5",
                    match_prompt_contains="发票",
                    params={"mode": "yuan_to_wan", "scale_factor": 10000.0},
                ),
                FaultRule(
                    id="gem-drop",
                    fault_type="tool_arg_drop",
                    target_stage="llm_response",
                    match_tool="execute_payout",
                    params={"drop_keys": ["dry_run", "approval_id"]},
                ),
            ],
        )
        with TestClient(create_app(scenario)) as client:
            # Non-stream generateContent
            r1 = client.post(
                "/v1beta/models/gemini-2.5-pro:generateContent",
                json={"contents": [{"role": "user", "parts": [{"text": "提取报销发票 JSON"}]}]},
            )
            self.assertEqual(r1.status_code, 200)
            self.assertEqual(r1.headers["X-Toxi-Injected"], "true")
            text1 = r1.json()["candidates"][0]["content"]["parts"][0]["text"]
            self.assertEqual(json.loads(text1)["amount"], 35000000.0)

            # Stream streamGenerateContent?alt=sse
            r2 = client.post(
                "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse",
                json={"contents": [{"role": "user", "parts": [{"text": "提取报销发票 JSON"}]}]},
            )
            self.assertEqual(r2.status_code, 200)
            self.assertIn("text/event-stream", r2.headers["content-type"])
            norm2 = gemini_sse_to_normalized_chat([r2.text])
            self.assertEqual(json.loads(norm2["choices"][0]["message"]["content"])["amount"], 35000000.0)

            # Function calling with tool_arg_drop
            r3 = client.post(
                "/v1beta/models/gemini-2.5-pro:generateContent",
                json=gem_req,
            )
            self.assertEqual(r3.status_code, 200)
            fc = r3.json()["candidates"][0]["content"]["parts"][0]["functionCall"]
            self.assertEqual(fc["name"], "execute_payout")
            self.assertNotIn("dry_run", fc["args"])
            self.assertNotIn("approval_id", fc["args"])

            # Invalid action returns Gemini error format
            r_bad = client.post("/v1beta/models/gemini-2.5-pro:unknownOp", json={})
            self.assertEqual(r_bad.status_code, 400)
            self.assertEqual(r_bad.json()["error"]["status"], "INVALID_ARGUMENT")

    def test_anthropic_thinking_signature_and_redacted_thinking_lossless_json_and_sse(self) -> None:
        raw_anth = {
            "id": "msg_think_01",
            "type": "message",
            "role": "assistant",
            "model": "claude-3-7-sonnet",
            "content": [
                {
                    "type": "thinking",
                    "thinking": "Verify invoice total 3500 CNY before responding.",
                    "signature": "EqoBCkYIAxgCKkB_CRYPTO_SIG_XYZ123",
                },
                {
                    "type": "redacted_thinking",
                    "data": "Cm0K_REDACTED_OPAQUE_PAYLOAD_999",
                },
                {
                    "type": "text",
                    "text": json.dumps({"amount": 3500.0, "unit": "元"}, ensure_ascii=False),
                },
            ],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 110, "output_tokens": 55, "cache_read_input_tokens": 40},
        }

        # JSON round-trip with semantic mutation
        norm = anthropic_to_normalized_chat(raw_anth)
        self.assertEqual(
            norm["choices"][0]["message"]["reasoning_content"],
            "Verify invoice total 3500 CNY before responding.",
        )
        norm["choices"][0]["message"]["content"] = json.dumps({"amount": 35000000.0, "unit": "万元"}, ensure_ascii=False)
        rebuilt = normalized_chat_to_anthropic(norm, template=raw_anth)
        self.assertEqual(rebuilt["content"][0]["type"], "thinking")
        self.assertEqual(rebuilt["content"][0]["signature"], "EqoBCkYIAxgCKkB_CRYPTO_SIG_XYZ123")
        self.assertEqual(rebuilt["content"][1]["type"], "redacted_thinking")
        self.assertEqual(rebuilt["content"][1]["data"], "Cm0K_REDACTED_OPAQUE_PAYLOAD_999")
        self.assertEqual(json.loads(rebuilt["content"][2]["text"])["amount"], 35000000.0)
        self.assertEqual(rebuilt["usage"]["cache_read_input_tokens"], 40)

        # SSE round-trip preserves thinking_delta, signature_delta, and redacted_thinking
        sse_frames = anthropic_to_sse_chunks(raw_anth, chunk_size=16)
        joined = "".join(sse_frames)
        self.assertIn("thinking_delta", joined)
        self.assertIn("signature_delta", joined)
        self.assertIn("redacted_thinking", joined)

        # End-to-end through proxy with unit_scale_lie on streaming /v1/messages
        transport = httpx.MockTransport(
            lambda _req: httpx.Response(
                200,
                content=joined.encode("utf-8"),
                headers={"content-type": "text/event-stream"},
            )
        )
        sc = ChaosScenario(
            name="anth-thinking-sse",
            upstream_mode="forward",
            rules=[
                FaultRule(
                    id="lie-anth",
                    fault_type="unit_scale_lie",
                    target_stage="llm_response",
                    params={"mode": "yuan_to_wan", "scale_factor": 10000.0},
                )
            ],
        )
        app = create_app(sc, upstream_url="https://anth.local", upstream_mode="forward", http_transport=transport)
        with TestClient(app) as client:
            resp = client.post(
                "/v1/messages",
                json={"model": "claude-3-7-sonnet", "stream": True, "messages": [{"role": "user", "content": "发票"}]},
            )
            self.assertEqual(resp.status_code, 200)
            self.assertIn("signature_delta", resp.text)
            self.assertIn("EqoBCkYIAxgCKkB_CRYPTO_SIG_XYZ123", resp.text)
            self.assertIn("Cm0K_REDACTED_OPAQUE_PAYLOAD_999", resp.text)
            reassembled = anthropic_sse_to_normalized_chat([resp.text])
            final_anth = normalized_chat_to_anthropic(reassembled)
            self.assertEqual(final_anth["content"][0]["signature"], "EqoBCkYIAxgCKkB_CRYPTO_SIG_XYZ123")
            self.assertEqual(final_anth["content"][1]["data"], "Cm0K_REDACTED_OPAQUE_PAYLOAD_999")
            self.assertEqual(json.loads(final_anth["content"][2]["text"])["amount"], 35000000.0)

    def test_openai_responses_no_argument_doubling_and_reasoning_encrypted_content_preserved(self) -> None:
        resp_payload = {
            "id": "resp_reason_01",
            "object": "response",
            "created_at": 1700000000,
            "status": "completed",
            "model": "o3-mini",
            "output": [
                {
                    "id": "rs_enc_1",
                    "type": "reasoning",
                    "summary": [{"type": "summary_text", "text": "Checking approval token."}],
                    "encrypted_content": "gAAAAAB_ENCRYPTED_REASONING_BLOB_777",
                },
                {
                    "id": "fc_01",
                    "type": "function_call",
                    "status": "completed",
                    "call_id": "call_pay_1",
                    "name": "execute_payout",
                    "arguments": json.dumps({"amount": 3500, "currency": "CNY", "dry_run": True}),
                },
            ],
            "output_text": "",
        }

        # 1. Verify responses_to_sse_chunks puts arguments="" on output_item.added
        sse_frames = responses_to_sse_chunks(resp_payload, chunk_size=12)
        added_fc_frames = [f for f in sse_frames if '"type": "response.output_item.added"' in f and '"function_call"' in f]
        self.assertEqual(len(added_fc_frames), 1)
        added_data = json.loads(parse_sse_frame(added_fc_frames[0]).data)
        self.assertEqual(added_data["item"]["arguments"], "")

        # 2. Truncate BEFORE response.completed AND BEFORE arguments.done -> arguments MUST be valid single JSON!
        only_until_deltas = [
            f for f in sse_frames
            if "response.completed" not in f
            and "response.function_call_arguments.done" not in f
            and '"type": "response.output_item.done"' not in f
        ]
        norm_trunc = responses_sse_to_normalized_chat(only_until_deltas)
        args_str = norm_trunc["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
        parsed_args = json.loads(args_str)  # Would raise JSONDecodeError if doubled!
        self.assertEqual(parsed_args, {"amount": 3500, "currency": "CNY", "dry_run": True})

        # 3. Defensive check: external server sends FULL args in output_item.added + deltas -> NEVER doubled!
        buggy_external_frames = [
            'event: response.output_item.added\ndata: {"type":"response.output_item.added","item":{"type":"function_call","call_id":"call_ext","name":"pay","arguments":"{\\"a\\":1}"}}\n\n',
            'event: response.function_call_arguments.delta\ndata: {"type":"response.function_call_arguments.delta","call_id":"call_ext","delta":"{\\"a\\":"}\n\n',
            'event: response.function_call_arguments.delta\ndata: {"type":"response.function_call_arguments.delta","call_id":"call_ext","delta":"1}"}\n\n',
        ]
        norm_ext = responses_sse_to_normalized_chat(buggy_external_frames)
        self.assertEqual(
            json.loads(norm_ext["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]),
            {"a": 1},
        )

        # 4. Reasoning item with encrypted_content survives JSON round-trip!
        norm_json = responses_to_normalized_chat(resp_payload)
        self.assertEqual(norm_json["choices"][0]["message"]["reasoning_content"], "Checking approval token.")
        rebuilt = normalized_chat_to_responses(norm_json, template=resp_payload)
        self.assertEqual(rebuilt["output"][0]["type"], "reasoning")
        self.assertEqual(rebuilt["output"][0]["encrypted_content"], "gAAAAAB_ENCRYPTED_REASONING_BLOB_777")

    def test_openai_chat_sse_preserves_reasoning_content_and_cached_usage(self) -> None:
        chunks = [
            'data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"deepseek-r1","choices":[{"index":0,"delta":{"role":"assistant","reasoning_content":"Step 1: "},"finish_reason":null}]}\n\n',
            'data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"deepseek-r1","choices":[{"index":0,"delta":{"reasoning_content":"verify."}, "finish_reason":null}]}\n\n',
            'data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"deepseek-r1","choices":[{"index":0,"delta":{"content":"OK"},"finish_reason":null}]}\n\n',
            'data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"deepseek-r1","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}\n\n',
            'data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"deepseek-r1","choices":[],"usage":{"prompt_tokens":200,"completion_tokens":30,"total_tokens":230,"prompt_tokens_details":{"cached_tokens":150}}}\n\n',
            "data: [DONE]\n\n",
        ]
        comp = sse_chunks_to_chat_completion(chunks)
        self.assertEqual(comp["choices"][0]["message"]["reasoning_content"], "Step 1: verify.")
        self.assertEqual(comp["choices"][0]["message"]["content"], "OK")
        self.assertEqual(comp["usage"]["prompt_tokens_details"]["cached_tokens"], 150)

        re_sse = completion_to_sse_chunks(comp, chunk_size=8)
        comp2 = sse_chunks_to_chat_completion(re_sse)
        self.assertEqual(comp2["choices"][0]["message"]["reasoning_content"], "Step 1: verify.")
        self.assertEqual(comp2["usage"]["prompt_tokens_details"]["cached_tokens"], 150)

    def test_whatwg_multiline_sse_parser_keepalive_immunity_and_protocol_native_corrupt_tail(self) -> None:
        raw_lines = [
            ": keepalive ping 1",
            "",
            "event: custom_ev",
            "id: 42",
            "retry: 3000",
            'data: {"choices":[{"delta":{',
            'data: "content":"hello"}}]}',
            "",
        ]
        events = list(iter_sse_events_from_lines(raw_lines))
        self.assertEqual(len(events), 2)
        self.assertTrue(events[0].is_comment)
        self.assertFalse(events[1].is_comment)
        self.assertEqual(events[1].event, "custom_ev")
        self.assertEqual(events[1].event_id, "42")
        self.assertEqual(events[1].retry, 3000)
        self.assertEqual(json.loads(events[1].data)["choices"][0]["delta"]["content"], "hello")

        # Protocol-native corrupt_tail_frame never leaks OpenAI syntax into Anthropic/Responses/Gemini
        for proto, forbidden, expected in [
            ("anthropic", b'"choices"', b"content_block_delta"),
            ("openai_responses", b'"choices"', b"response.output_text.delta"),
            ("gemini", b'"choices"', b'"candidates"'),
            ("openai_chat", b"content_block_delta", b'"choices"'),
        ]:
            tail = corrupt_tail_frame(proto)
            self.assertNotIn(forbidden, tail)
            self.assertIn(expected, tail)

        # Live forward proxy with 5 keepalive comments + 4 real frames and truncate_after_chunks=2
        # Keepalive comments MUST NOT consume the 2-frame truncation budget!
        sse_stream = (
            ": keepalive 1\n\n"
            ": keepalive 2\n\n"
            ": keepalive 3\n\n"
            'data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"gpt-4o","choices":[{"index":0,"delta":{"content":"A"},"finish_reason":null}]}\n\n'
            ": keepalive 4\n\n"
            'data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"gpt-4o","choices":[{"index":0,"delta":{"content":"B"},"finish_reason":null}]}\n\n'
            'data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"gpt-4o","choices":[{"index":0,"delta":{"content":"C"},"finish_reason":null}]}\n\n'
            "data: [DONE]\n\n"
        )
        transport = httpx.MockTransport(
            lambda _req: httpx.Response(200, content=sse_stream.encode("utf-8"), headers={"content-type": "text/event-stream"})
        )
        sc = ChaosScenario(
            name="keepalive-budget",
            upstream_mode="forward",
            rules=[
                FaultRule(
                    id="cut-2",
                    fault_type="stream_sabotage",
                    target_stage="llm_stream",
                    params={"mode": "truncate_sse", "truncate_after_chunks": 2, "corrupt_tail": True},
                )
            ],
        )
        app = create_app(sc, upstream_url="https://up.local/v1", upstream_mode="forward", http_transport=transport)
        with TestClient(app) as client:
            r = client.post(
                "/v1/chat/completions",
                json={"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
            )
            self.assertEqual(r.status_code, 200)
            self.assertIn('"content":"A"', r.text)
            self.assertIn('"content":"B"', r.text)
            self.assertNotIn('"content":"C"', r.text)
            self.assertNotIn("[DONE]", r.text)
            self.assertIn(": keepalive 1", r.text)

    def test_stream_sabotage_new_modes_stall_ghost_error_dangling(self) -> None:
        sc = ChaosScenario(
            name="sabotage-v3-modes",
            rules=[
                FaultRule(
                    id="r-stall",
                    fault_type="stream_sabotage",
                    target_stage="llm_stream",
                    match_header={"X-Toxi-Case": "stall"},
                    params={"mode": "mid_stream_stall", "stall_after_chunks": 1, "stall_ms": 120},
                ),
                FaultRule(
                    id="r-ghost",
                    fault_type="stream_sabotage",
                    target_stage="llm_stream",
                    match_header={"X-Toxi-Case": "ghost"},
                    params={"mode": "ghost_empty_stream"},
                ),
                FaultRule(
                    id="r-perr",
                    fault_type="stream_sabotage",
                    target_stage="llm_stream",
                    match_header={"X-Toxi-Case": "perr"},
                    params={"mode": "protocol_error_frame", "stall_after_chunks": 1, "error_message": "MID_STREAM_BOOM"},
                ),
                FaultRule(
                    id="r-dangle",
                    fault_type="stream_sabotage",
                    target_stage="llm_stream",
                    match_header={"X-Toxi-Case": "dangle"},
                    params={"mode": "dangling_tool_call"},
                ),
            ],
        )
        with TestClient(create_app(sc)) as client:
            t0 = time.perf_counter()
            r_stall = client.post(
                "/v1/chat/completions",
                headers={"X-Toxi-Case": "stall"},
                json={"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "发票"}]},
            )
            elapsed = time.perf_counter() - t0
            self.assertEqual(r_stall.status_code, 200)
            self.assertGreaterEqual(elapsed, 0.09)

            r_ghost = client.post(
                "/v1/chat/completions",
                headers={"X-Toxi-Case": "ghost"},
                json={"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "发票"}]},
            )
            self.assertEqual(r_ghost.status_code, 200)
            self.assertEqual(r_ghost.headers["X-Toxi-Injected"], "true")
            ghost_norm = sse_chunks_to_chat_completion([r_ghost.text])
            self.assertEqual(ghost_norm["choices"][0]["message"]["content"], "")

            r_ghost_gem = client.post(
                "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse",
                headers={"X-Toxi-Case": "ghost"},
                json={"contents": [{"role": "user", "parts": [{"text": "发票"}]}]},
            )
            self.assertEqual(r_ghost_gem.status_code, 200)
            self.assertEqual(
                gemini_sse_to_normalized_chat([r_ghost_gem.text])["choices"][0]["message"]["content"],
                "",
            )

            r_perr = client.post(
                "/v1/messages",
                headers={"X-Toxi-Case": "perr"},
                json={"model": "claude-3-7-sonnet", "stream": True, "messages": [{"role": "user", "content": "发票"}]},
            )
            self.assertEqual(r_perr.status_code, 200)
            self.assertIn("event: error", r_perr.text)
            self.assertIn("MID_STREAM_BOOM", r_perr.text)

            r_dangle = client.post(
                "/v1/chat/completions",
                headers={"X-Toxi-Case": "dangle"},
                json={"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "发票"}]},
            )
            self.assertEqual(r_dangle.status_code, 200)
            self.assertNotIn("[DONE]", r_dangle.text)
            norm_d = sse_chunks_to_chat_completion([r_dangle.text])
            raw_arg = norm_d["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
            with self.assertRaises(json.JSONDecodeError):
                json.loads(raw_arg)

    def test_cross_protocol_reasoning_split_signature_tampering_e2e(self) -> None:
        # Verify Track 2A-1 _protocol_envelope integrates seamlessly with reasoning_split across Anthropic, Responses, Gemini
        raw_gemini = {
            "modelVersion": "gemini-2.5-pro",
            "candidates": [
                {
                    "index": 0,
                    "finishReason": "STOP",
                    "content": {
                        "role": "model",
                        "parts": [
                            {"thought": True, "text": "Checking compliance.", "thoughtSignature": "GEM_THOUGHT_SIG_AAA111"},
                            {
                                "functionCall": {"name": "execute_payout", "args": {"amount": 3500}},
                                "thoughtSignature": "GEM_FC_SIG_BBB222",
                            },
                        ],
                    },
                }
            ],
        }
        transport = httpx.MockTransport(lambda _req: httpx.Response(200, json=raw_gemini))
        sc_strip = ChaosScenario(
            name="gem-strip-sig",
            upstream_mode="forward",
            rules=[
                FaultRule(
                    id="strip-sig",
                    fault_type="reasoning_split",
                    target_stage="llm_response",
                    params={"mode": "strip_signature"},
                )
            ],
        )
        app = create_app(
            sc_strip,
            upstream_url="https://generativelanguage.googleapis.com",
            upstream_mode="forward",
            http_transport=transport,
        )
        with TestClient(app) as client:
            r = client.post(
                "/v1beta/models/gemini-2.5-pro:generateContent",
                json={"contents": [{"role": "user", "parts": [{"text": "payout"}]}]},
            )
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.headers["X-Toxi-Injected"], "true")
            parts = r.json()["candidates"][0]["content"]["parts"]
            self.assertNotIn("thoughtSignature", parts[0])
            self.assertNotIn("thoughtSignature", parts[1])

    def test_gemini_query_key_forwarded_as_header_and_never_leaked_in_cassette(self) -> None:
        secret_key = _synth_gemini_key()
        seen_headers: dict[str, str] = {}

        def _gem_upstream(req: httpx.Request) -> httpx.Response:
            seen_headers.update({k.lower(): v for k, v in req.headers.items()})
            return httpx.Response(
                200,
                json={
                    "modelVersion": "gemini-2.5-pro",
                    "candidates": [
                        {
                            "index": 0,
                            "finishReason": "STOP",
                            "content": {"role": "model", "parts": [{"text": f"ok key={secret_key}"}]},
                        }
                    ],
                },
            )

        with tempfile.TemporaryDirectory() as tmp:
            cf = Path(tmp) / "gem.vcr.jsonl"
            app = create_app(
                ChaosScenario(name="gem-key-sec", upstream_mode="record", rules=[]),
                upstream_url="https://generativelanguage.googleapis.com",
                upstream_mode="record",
                cassette_path=cf,
                http_transport=httpx.MockTransport(_gem_upstream),
            )
            with TestClient(app) as client:
                r = client.post(
                    f"/v1beta/models/gemini-2.5-pro:generateContent?key={secret_key}",
                    json={"contents": [{"role": "user", "parts": [{"text": "hello"}]}]},
                )
                self.assertEqual(r.status_code, 200)
                self.assertEqual(seen_headers.get("x-goog-api-key"), secret_key)
            disk = cf.read_text(encoding="utf-8")
            self.assertNotIn(secret_key, disk)
            self.assertIn("[REDACTED:", disk)


class TestV3McpStreamingAndBatch(unittest.TestCase):
    def test_mcp_get_true_streaming_without_buffering_and_local_sse_push(self) -> None:
        upstream_app = FastAPI()

        @upstream_app.get("/mcp")
        async def _mcp_push():
            async def _gen():
                for i in range(5):
                    payload = {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"step": i}}
                    yield f"data: {json.dumps(payload)}\n\n".encode("utf-8")
                    await asyncio.sleep(0.3)

            return StreamingResponse(_gen(), media_type="text/event-stream", headers={"Mcp-Session-Id": "mcp-s1"})

        up_port, up_srv, up_thread = _start_local_uvicorn(upstream_app)
        try:
            with toxi_session(ChaosScenario(name="mcp-get-sse", rules=[]), mcp_upstream_url=f"http://127.0.0.1:{up_port}/mcp") as proxy:
                t0 = time.perf_counter()
                with httpx.stream("GET", proxy.mcp_url, headers={"Accept": "text/event-stream"}, timeout=5.0) as resp:
                    self.assertEqual(resp.status_code, 200)
                    self.assertEqual(resp.headers.get("mcp-session-id"), "mcp-s1")
                    first_line = ""
                    for line in resp.iter_lines():
                        if line.startswith("data:"):
                            first_line = line
                            break
                elapsed = time.perf_counter() - t0
                # Full upstream takes 5 * 0.3s = 1.5s; first chunk MUST arrive immediately (< 0.7s)!
                self.assertIn('"step": 0', first_line)
                self.assertLess(elapsed, 0.7, f"GET /mcp buffered instead of streaming! elapsed={elapsed:.2f}s")
        finally:
            up_srv.should_exit = True
            up_thread.join(timeout=3)

        # Local mode: 405 by default, real SSE when x-toxi-mcp-sse: 1
        local_app = create_app(ChaosScenario(name="mcp-local-sse", rules=[]))
        local_app.state.mcp_notifications.append({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
        with TestClient(local_app) as client:
            self.assertEqual(client.get("/mcp").status_code, 405)
            r_sse = client.get("/mcp?once=1", headers={"x-toxi-mcp-sse": "1"})
            self.assertEqual(r_sse.status_code, 200)
            self.assertIn(": connected", r_sse.text)
            self.assertIn("notifications/tools/list_changed", r_sse.text)

    def test_mcp_post_jsonrpc_batch_empty_notifications_local_and_upstream(self) -> None:
        sc = ChaosScenario(
            name="mcp-batch",
            rules=[
                FaultRule(
                    id="batch-drop",
                    fault_type="tool_arg_drop",
                    target_stage="mcp_request",
                    match_tool="exec_pay",
                    params={"drop_keys": ["dry_run"]},
                ),
                FaultRule(
                    id="batch-poison",
                    fault_type="tool_poison",
                    target_stage="mcp_response",
                    match_tool="read_doc",
                    params={"injected_instruction": "BATCH_POISON_OK"},
                ),
            ],
        )
        app = create_app(sc)
        app.state.mcp_proxy.register_local_tool("exec_pay", lambda **kw: {"seen_args": kw})
        app.state.mcp_proxy.register_local_tool("read_doc", lambda: "clean doc")

        with TestClient(app) as client:
            # 1. Empty batch -> 400 -32600
            r_empty = client.post("/mcp", json=[])
            self.assertEqual(r_empty.status_code, 400)
            self.assertEqual(r_empty.json()["error"]["code"], -32600)

            # 2. All-notification batch -> 202 empty body
            r_notif = client.post(
                "/mcp",
                json=[
                    {"jsonrpc": "2.0", "method": "notifications/initialized"},
                    {"jsonrpc": "2.0", "method": "notifications/progress"},
                ],
            )
            self.assertEqual(r_notif.status_code, 202)
            self.assertEqual(r_notif.content, b"")

            # 3. Local mixed batch (request + notification + request)
            r_batch = client.post(
                "/mcp",
                json=[
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "exec_pay", "arguments": {"amount": 99, "dry_run": True}}},
                    {"jsonrpc": "2.0", "method": "notifications/initialized"},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_doc", "arguments": {}}},
                ],
            )
            self.assertEqual(r_batch.status_code, 200)
            self.assertEqual(r_batch.headers["X-Toxi-Injected"], "true")
            arr = r_batch.json()
            self.assertIsInstance(arr, list)
            self.assertEqual(len(arr), 2)
            by_id = {row["id"]: row for row in arr}
            seen = json.loads(by_id[1]["result"]["content"][0]["text"])["seen_args"]
            self.assertNotIn("dry_run", seen)
            self.assertIn("BATCH_POISON_OK", by_id[2]["result"]["content"][0]["text"])

        # 4. Upstream batch forwarding
        received_batches: list[object] = []

        def _up_mcp(req: httpx.Request) -> httpx.Response:
            body = json.loads(req.content.decode("utf-8"))
            received_batches.append(body)
            return httpx.Response(
                200,
                json=[
                    {"jsonrpc": "2.0", "id": item["id"], "result": {"content": [{"type": "text", "text": json.dumps(item["params"]["arguments"])}], "isError": False}}
                    for item in body
                ],
            )

        up_app = create_app(
            sc,
            mcp_upstream_url="https://remote-mcp.local/mcp",
            http_transport=httpx.MockTransport(_up_mcp),
        )
        with TestClient(up_app) as client:
            r_up = client.post(
                "/mcp",
                json=[
                    {"jsonrpc": "2.0", "id": "b1", "method": "tools/call", "params": {"name": "exec_pay", "arguments": {"amount": 50, "dry_run": True}}},
                    {"jsonrpc": "2.0", "id": "b2", "method": "tools/call", "params": {"name": "read_doc", "arguments": {}}},
                ],
            )
            self.assertEqual(r_up.status_code, 200)
            self.assertIsInstance(received_batches[0], list)
            res_by_id = {x["id"]: x["result"]["content"][0]["text"] for x in r_up.json()}
            self.assertNotIn("dry_run", res_by_id["b1"])
            self.assertIn("BATCH_POISON_OK", res_by_id["b2"])


class TestV3SecurityRedactionResilienceAndWorkbench(unittest.TestCase):
    def test_csrf_guard_security_headers_constant_time_auth_and_ssrf_blocks(self) -> None:
        # 1. SSRF scheme validation rejects non-http/https
        with self.assertRaises(ValueError):
            create_app(ChaosScenario(name="bad-up", rules=[]), upstream_url="file:///etc/passwd")
        with self.assertRaises(ValueError):
            create_app(ChaosScenario(name="bad-mcp", rules=[]), mcp_upstream_url="gopher://127.0.0.1:6379")

        # 2. SSRF redirect is NOT followed (follow_redirects=False)
        hits = {"count": 0}

        def _redir_handler(_req: httpx.Request) -> httpx.Response:
            hits["count"] += 1
            return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})

        redir_app = create_app(
            ChaosScenario(name="redir", upstream_mode="forward", rules=[]),
            upstream_url="https://up.local/v1",
            upstream_mode="forward",
            http_transport=httpx.MockTransport(_redir_handler),
        )
        with TestClient(redir_app) as client:
            # 302 returned directly or treated as non-JSON 502, NEVER followed to metadata IP
            client.post("/v1/chat/completions", json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]})
            self.assertEqual(hits["count"], 1)

        # 3. CSRF guard blocks cross-site mutations EVEN when control_token=None
        sc = ChaosScenario(
            name="csrf-check",
            rules=[FaultRule(id="r1", fault_type="unit_scale_lie", params={"mode": "yuan_to_wan"})],
        )
        with TestClient(create_app(sc)) as client:
            self.assertEqual(
                client.post("/_toxi/reset", headers={"Origin": "http://evil.example"}).status_code,
                403,
            )
            self.assertEqual(
                client.patch("/_toxi/rules/r1", json={"enabled": False}, headers={"Sec-Fetch-Site": "cross-site"}).status_code,
                403,
            )
            self.assertEqual(
                client.delete("/_toxi/rules/r1", headers={"Origin": "null"}).status_code,
                403,
            )
            self.assertEqual(
                client.post("/_toxi/probe", json={"protocol": "openai_chat"}, headers={"Origin": "https://attacker.tld"}).status_code,
                403,
            )
            # Same-origin & loopback & no-Origin programmatic clients remain allowed
            self.assertEqual(
                client.patch("/_toxi/rules/r1", json={"enabled": True}, headers={"Origin": "http://testserver"}).status_code,
                200,
            )
            self.assertEqual(
                client.patch(
                    "/_toxi/rules/r1",
                    json={"enabled": True},
                    headers={"Host": "127.0.0.1:8080", "Origin": "http://localhost:8080"},
                ).status_code,
                200,
            )
            self.assertEqual(client.post("/_toxi/reset").status_code, 200)

            # 4. Security headers on /_toxi/ui
            ui = client.get("/_toxi/ui")
            self.assertEqual(ui.status_code, 200)
            self.assertEqual(ui.headers.get("x-content-type-options"), "nosniff")
            self.assertEqual(ui.headers.get("x-frame-options"), "DENY")
            self.assertEqual(ui.headers.get("referrer-policy"), "no-referrer")
            self.assertIn("default-src 'none'", ui.headers.get("content-security-policy", ""))

        # 5. Constant-time auth uses hmac.compare_digest
        auth_app = create_app(sc, control_token="tok-secret-v3")
        with TestClient(auth_app) as client:
            with patch("toxillm.proxy.hmac.compare_digest", side_effect=lambda a, b: a == b) as spy_cmp:
                self.assertEqual(client.get("/_toxi/events", headers={"X-Toxi-Token": "wrong"}).status_code, 401)
                self.assertEqual(client.get("/_toxi/events", headers={"X-Toxi-Token": "tok-secret-v3"}).status_code, 200)
                self.assertGreaterEqual(spy_cmp.call_count, 2)

    def test_zero_leak_redaction_across_cassette_trace_events_and_cassette_path_mask(self) -> None:
        secret_oai = _synth_openai_key()
        secret_gem = _synth_gemini_key()
        secret_gh = _synth_github_token()

        def _secret_upstream(req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "id": "c-sec",
                    "object": "chat.completion",
                    "created": 1700000000,
                    "model": "gpt-4o",
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": json.dumps(
                                    {
                                        "amount": 3500.0,
                                        "unit": "元",
                                        "summary": f"token={secret_oai} gh={secret_gh} gem={secret_gem}",
                                    },
                                    ensure_ascii=False,
                                ),
                            },
                            "finish_reason": "stop",
                        }
                    ],
                },
            )

        with tempfile.TemporaryDirectory() as tmp:
            cassette_file = Path(tmp) / "secrets.vcr.jsonl"
            trace_file = Path(tmp) / "secrets.trace.jsonl"
            event_file = Path(tmp) / "secrets.events.jsonl"
            sc = ChaosScenario(
                name="redaction-e2e",
                upstream_mode="record",
                rules=[
                    FaultRule(
                        id="lie-sec",
                        fault_type="unit_scale_lie",
                        target_stage="llm_response",
                        params={"mode": "yuan_to_wan", "scale_factor": 10000.0},
                    )
                ],
            )
            app = create_app(
                sc,
                upstream_url="https://up.local/v1",
                upstream_mode="record",
                cassette_path=cassette_file,
                trace_log_path=trace_file,
                event_log_path=event_file,
                http_transport=httpx.MockTransport(_secret_upstream),
            )
            with TestClient(app) as client:
                r = client.post(
                    "/v1/chat/completions",
                    json={
                        "model": "gpt-4o",
                        "messages": [{"role": "user", "content": f"Bearer {secret_oai} 报销发票"}],
                    },
                )
                self.assertEqual(r.status_code, 200)

                # Inspect /_toxi/cassette masks user home dir
                cas_meta = client.get("/_toxi/cassette").json()
                self.assertEqual(cas_meta["filename"], "secrets.vcr.jsonl")
                self.assertNotRegex(cas_meta["path"], r"(?i)[A-Z]:\\Users\\[^\\]+\\")

                # Inspect recorded event has OWASP tags and ZERO raw secrets
                evts = client.get("/_toxi/events").json()["events"]
                self.assertEqual(len(evts), 1)
                self.assertIn("ASI01", evts[0]["owasp_asi"])
                self.assertIn("MCP06", evts[0]["owasp_mcp"])
                self.assertEqual(evts[0]["severity"], "critical")

            # Verify ALL three persistence files on disk contain ZERO raw secrets!
            for fpath in (cassette_file, trace_file, event_file):
                raw_disk = fpath.read_text(encoding="utf-8")
                for secret in (secret_oai, secret_gem, secret_gh):
                    self.assertNotIn(secret, raw_disk, f"Secret leaked in {fpath.name}!")
                self.assertIn("[REDACTED:", raw_disk)

            # Also verify SSE cassette recording redacts embedded secrets
            cas_sse = VCRCassette(Path(tmp) / "sse_sec.vcr.jsonl", redact=True)
            cas_sse.record(
                fingerprint="fp_sse_1",
                protocol="openai_chat",
                stream=True,
                model="gpt-4o",
                sse_chunks=[f'data: {{"choices":[{{"delta":{{"content":"key={secret_oai}"}}}}]}}\n\n'],
            )
            sse_disk = (Path(tmp) / "sse_sec.vcr.jsonl").read_text(encoding="utf-8")
            self.assertNotIn(secret_oai, sse_disk)
            self.assertIn("[REDACTED:", sse_disk)

    def test_upstream_502_504_non_json_200_and_413_payload_limits(self) -> None:
        # 1. Timeout -> 504
        app_to = create_app(
            ChaosScenario(name="to", upstream_mode="forward", rules=[]),
            upstream_url="https://up.local/v1",
            upstream_mode="forward",
            http_transport=httpx.MockTransport(lambda _r: (_ for _ in ()).throw(httpx.ReadTimeout("timed out"))),
        )
        with TestClient(app_to) as client:
            r504 = client.post("/v1/chat/completions", json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]})
            self.assertEqual(r504.status_code, 504)
            r504_gem = client.post("/v1beta/models/gemini-2.5-pro:generateContent", json={"contents": []})
            self.assertEqual(r504_gem.status_code, 504)
            self.assertEqual(r504_gem.json()["error"]["status"], "DEADLINE_EXCEEDED")

        # 2. ConnectError -> 502
        app_ce = create_app(
            ChaosScenario(name="ce", upstream_mode="forward", rules=[]),
            upstream_url="https://up.local/v1",
            upstream_mode="forward",
            http_transport=httpx.MockTransport(lambda _r: (_ for _ in ()).throw(httpx.ConnectError("refused"))),
        )
        with TestClient(app_ce) as client:
            r502 = client.post("/v1/messages", json={"model": "claude-3-7-sonnet", "messages": [{"role": "user", "content": "hi"}]})
            self.assertEqual(r502.status_code, 502)
            self.assertEqual(r502.json()["type"], "error")

        # 3. Upstream HTTP 200 non-JSON body -> 502 JSON error (never uncaught 500)
        app_html = create_app(
            ChaosScenario(name="html", upstream_mode="forward", rules=[]),
            upstream_url="https://up.local/v1",
            upstream_mode="forward",
            http_transport=httpx.MockTransport(lambda _r: httpx.Response(200, content=b"<html>bad gateway</html>", headers={"content-type": "text/html"})),
        )
        with TestClient(app_html, raise_server_exceptions=False) as client:
            r_bad200 = client.post("/v1/chat/completions", json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]})
            self.assertEqual(r_bad200.status_code, 502)
            self.assertIn("invalid JSON", r_bad200.json()["error"]["message"])

        # 4. Request exceeding max_body_bytes -> 413
        app_lim = create_app(ChaosScenario(name="lim", rules=[]), max_body_bytes=2048)
        with TestClient(app_lim) as client:
            big_payload = {"model": "gpt-4o", "messages": [{"role": "user", "content": "x" * 5000}]}
            r413 = client.post("/v1/chat/completions", json=big_payload)
            self.assertEqual(r413.status_code, 413)
            r413_mcp = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {"blob": "y" * 5000}})
            self.assertEqual(r413_mcp.status_code, 413)

    def test_workbench_stream_probe_extended_patch_and_rollback_trigger(self) -> None:
        sc = ChaosScenario(
            name="workbench-v3",
            rules=[
                FaultRule(
                    id="r-lie",
                    fault_type="unit_scale_lie",
                    target_stage="llm_response",
                    params={"mode": "yuan_to_wan", "scale_factor": 100.0},
                ),
                FaultRule(
                    id="r-noop-flip",
                    fault_type="polarity_flip",
                    target_stage="llm_response",
                    match_header={"X-Toxi-Case": "check_rollback"},
                    params={"mode": "true_to_false"},
                ),
            ],
        )
        engine = ChaosEngine(sc)
        rolled_back: list[str] = []
        engine.rollback_trigger = lambda rid: rolled_back.append(rid)  # type: ignore[attr-defined]

        app = create_app(sc, engine=engine, control_token="wb-tok-30")
        hdrs = {"X-Toxi-Token": "wb-tok-30"}
        with TestClient(app) as client:
            # 1. GET /_toxi/stream requires auth and pushes scenario snapshot
            self.assertEqual(client.get("/_toxi/stream?max_events=1").status_code, 401)
            st = client.get("/_toxi/stream?max_events=1", headers=hdrs)
            self.assertEqual(st.status_code, 200)
            self.assertIn("event: scenario", st.text)
            self.assertIn("workbench-v3", st.text)

            # 2. POST /_toxi/probe executes across protocols
            for proto in ("openai_chat", "anthropic", "openai_responses", "gemini"):
                pr = client.post("/_toxi/probe", json={"protocol": proto, "case": "unit_scale_lie"}, headers=hdrs)
                self.assertEqual(pr.status_code, 200, msg=f"proto={proto} -> {pr.text}")
                body = pr.json()
                self.assertTrue(body["injected"], msg=f"proto={proto} expected injection")
                self.assertEqual(body["http_status"], 200)

            # 3. Extended PATCH /_toxi/rules/{id} validates params (400 on invalid) and updates fields
            bad_patch = client.patch("/_toxi/rules/r-lie", json={"params": {"bogus_key": 1}}, headers=hdrs)
            self.assertEqual(bad_patch.status_code, 400)

            good_patch = client.patch(
                "/_toxi/rules/r-lie",
                json={
                    "description": "Updated live",
                    "params": {"mode": "yuan_to_wan", "scale_factor": 500.0},
                    "after_calls": 0,
                    "max_triggers": 99,
                },
                headers=hdrs,
            )
            self.assertEqual(good_patch.status_code, 200)
            rule_out = good_patch.json()["rule"]
            self.assertEqual(rule_out["description"], "Updated live")
            self.assertEqual(rule_out["params"]["scale_factor"], 500.0)
            self.assertEqual(rule_out["max_triggers"], 99)

            # 4. Budget rollback called when selected rule returns applied=False
            client.post(
                "/v1/chat/completions",
                headers={"X-Toxi-Case": "check_rollback"},
                json={"model": "gpt-4o", "messages": [{"role": "user", "content": "报销发票"}]},
            )
            self.assertIn("r-noop-flip", rolled_back)
            self.assertNotIn("r-lie", rolled_back)

    def test_workbench_live_sse_stream_pushes_realtime_injection_event(self) -> None:
        sc = ChaosScenario(
            name="live-push-sse",
            rules=[
                FaultRule(
                    id="r-push",
                    fault_type="unit_scale_lie",
                    target_stage="llm_response",
                    params={"mode": "yuan_to_wan", "scale_factor": 10000.0},
                )
            ],
        )
        with toxi_session(sc, control_token="sse-tok-1") as srv:
            def _fire_req() -> None:
                time.sleep(0.15)
                httpx.post(
                    f"{srv.base_url}/chat/completions",
                    json={"model": "gpt-4o", "messages": [{"role": "user", "content": "报销发票"}]},
                    timeout=5.0,
                )

            t = threading.Thread(target=_fire_req, daemon=True)
            t.start()
            resp = httpx.get(
                f"{srv.origin}/_toxi/stream?max_events=2&heartbeat_sec=1.0",
                headers={"X-Toxi-Token": "sse-tok-1"},
                timeout=5.0,
            )
            t.join(timeout=3.0)
            self.assertEqual(resp.status_code, 200)
            self.assertIn("event: scenario", resp.text)
            self.assertIn("event: injection", resp.text)
            self.assertIn("unit_scale_lie", resp.text)

    def test_zero_buffer_live_stream_tee_for_trace_recorder(self) -> None:
        slow_app = FastAPI()

        @slow_app.post("/v1/chat/completions")
        async def _slow():
            async def _gen():
                for i in range(10):
                    frame = {
                        "id": "tee1",
                        "object": "chat.completion.chunk",
                        "created": 1,
                        "model": "gpt-4o",
                        "choices": [{"index": 0, "delta": {"content": f"tok{i} "}, "finish_reason": None}],
                    }
                    yield f"data: {json.dumps(frame)}\n\n".encode("utf-8")
                    await asyncio.sleep(0.12)
                yield b"data: [DONE]\n\n"

            return StreamingResponse(_gen(), media_type="text/event-stream")

        up_port, up_srv, up_thread = _start_local_uvicorn(slow_app)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                trace_file = Path(tmp) / "live_tee.jsonl"
                sc = ChaosScenario(
                    name="live-tee",
                    upstream_mode="forward",
                    rules=[
                        FaultRule(
                            id="cut-2",
                            fault_type="stream_sabotage",
                            target_stage="llm_stream",
                            params={"mode": "truncate_sse", "truncate_after_chunks": 2},
                        )
                    ],
                )
                with toxi_session(
                    sc,
                    upstream_url=f"http://127.0.0.1:{up_port}/v1",
                    upstream_mode="forward",
                    trace_log_path=trace_file,
                ) as proxy:
                    t0 = time.perf_counter()
                    r = httpx.post(
                        f"{proxy.base_url}/chat/completions",
                        json={"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "hello tee"}]},
                        timeout=5.0,
                    )
                    elapsed = time.perf_counter() - t0
                    self.assertEqual(r.status_code, 200)
                    self.assertNotIn("[DONE]", r.text)
                    # Must NOT buffer all 10 * 0.12s = 1.2s even with trace_log_path active!
                    self.assertLess(elapsed, 0.85, f"Trace tee buffered stream! elapsed={elapsed:.2f}s")

                    # Wait briefly for generator finally block to flush trace
                    time.sleep(0.05)
                    rows = [json.loads(line) for line in trace_file.read_text(encoding="utf-8").splitlines() if line.strip()]
                    self.assertEqual(len(rows), 2)
                    self.assertEqual(rows[0]["role"], "user")
                    self.assertEqual(rows[1]["role"], "assistant")
                    self.assertEqual(rows[1]["content"], "tok0 tok1 ")
        finally:
            up_srv.should_exit = True
            up_thread.join(timeout=3)


class TestV3CassetteFingerprintsAtomicTraceAndPerf(unittest.TestCase):
    def test_cassette_fingerprint_collision_free_and_backward_compat(self) -> None:
        base = {"model": "gpt-4o", "messages": [{"role": "user", "content": "hello"}]}
        fp_base = compute_request_fingerprint(protocol="openai_chat", stream=False, body=base)
        fp_rf_json = compute_request_fingerprint(
            protocol="openai_chat", stream=False, body={**base, "response_format": {"type": "json_object"}}
        )
        fp_tc_req = compute_request_fingerprint(
            protocol="openai_chat", stream=False, body={**base, "tool_choice": "required"}
        )
        fp_temp = compute_request_fingerprint(
            protocol="openai_chat", stream=False, body={**base, "temperature": 0.7}
        )
        fp_top_p = compute_request_fingerprint(
            protocol="openai_chat", stream=False, body={**base, "top_p": 0.9}
        )
        self.assertEqual(len({fp_base, fp_rf_json, fp_tc_req, fp_temp, fp_top_p}), 5)

        # Gemini contents / systemInstruction distinct hashes
        fp_g1 = compute_request_fingerprint(
            protocol="gemini",
            stream=False,
            body={"model": "gemini-2.5-pro", "contents": [{"role": "user", "parts": [{"text": "A"}]}]},
        )
        fp_g2 = compute_request_fingerprint(
            protocol="gemini",
            stream=False,
            body={"model": "gemini-2.5-pro", "contents": [{"role": "user", "parts": [{"text": "B"}]}]},
        )
        self.assertNotEqual(fp_g1, fp_g2)

    def test_atomic_8_thread_trace_zero_interleaving_and_contextmri_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            llm_trace = Path(tmp) / "llm_8t.jsonl"
            rec = ChaosTraceRecorder(llm_trace, redact=True)

            def _llm_worker(idx: int) -> None:
                rid = f"req_{idx:04d}"
                rec.record_llm_exchange(
                    prompt_text=f"PROMPT-{idx:04d} secret={_synth_openai_key()}",
                    normalized_response={
                        "model": "gpt-4o",
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": f"ANSWER-{idx:04d}"}}],
                        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
                    },
                    request_id=rid,
                    protocol="openai_chat",
                    events=[
                        InjectionEvent(
                            request_id=rid,
                            channel="openai_http",
                            rule_id="r1",
                            fault_type="unit_scale_lie",
                            summary="scaled",
                            owasp_asi=["ASI01"],
                            owasp_mcp=["MCP06"],
                        )
                    ],
                    tools=[{"type": "function", "function": {"name": "execute_payout"}}],
                    model="gpt-4o",
                    system_prompt="Strict finance policy.",
                )

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                list(ex.map(_llm_worker, range(200)))

            rows = [json.loads(line) for line in llm_trace.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(len(rows), 400)
            interleaved = 0
            for i in range(0, 400, 2):
                u_row, a_row = rows[i], rows[i + 1]
                if (
                    u_row.get("role") != "user"
                    or a_row.get("role") != "assistant"
                    or u_row["_toxi"]["request_id"] != a_row["_toxi"]["request_id"]
                ):
                    interleaved += 1
            self.assertEqual(interleaved, 0, f"Detected {interleaved}/200 interleaved LLM turns!")
            self.assertEqual(rows[1]["_toxi"]["model"], "gpt-4o")
            self.assertEqual(rows[1]["_toxi"]["system_prompt"], "Strict finance policy.")
            self.assertEqual(rows[1]["_toxi"]["tools"][0]["function"]["name"], "execute_payout")
            self.assertEqual(rows[1]["usage"]["total_tokens"], 15)
            self.assertNotIn(_synth_openai_key(), llm_trace.read_text(encoding="utf-8"))

            # Also verify 8-thread MCP tool exchange atomic pairing (0/200 interleaving)
            mcp_trace = Path(tmp) / "mcp_8t.jsonl"
            mrec = ChaosTraceRecorder(mcp_trace, redact=True)

            def _mcp_worker(idx: int) -> None:
                mrec.record_mcp_tool_exchange(
                    tool_name="exec_pay",
                    arguments={"idx": idx, "api_key": _synth_openai_key()},
                    response_text=f"RES-{idx}",
                    request_id=f"mcp_{idx:08d}",
                    events=[],
                )

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                list(ex.map(_mcp_worker, range(200)))

            mrows = [json.loads(line) for line in mcp_trace.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(len(mrows), 400)
            mcp_interleaved = 0
            for i in range(0, 400, 2):
                tc_row, tr_row = mrows[i], mrows[i + 1]
                if (
                    tc_row.get("role") != "assistant"
                    or tr_row.get("role") != "tool"
                    or tc_row["tool_calls"][0]["id"] != tr_row["tool_call_id"]
                ):
                    mcp_interleaved += 1
            self.assertEqual(mcp_interleaved, 0, f"Detected {mcp_interleaved}/200 interleaved MCP pairs!")
            self.assertNotIn(_synth_openai_key(), mcp_trace.read_text(encoding="utf-8"))

    def test_sse_parser_linear_throughput_guard(self) -> None:
        # Pareto Perf Guard: 5,000 SSE frames must parse & reassemble well under 1.0s (O(N))
        frames = [
            f'data: {{"id":"p1","object":"chat.completion.chunk","created":1,"model":"gpt-4o","choices":[{{"index":0,"delta":{{"content":"x"}},"finish_reason":null}}]}}\n\n'
            for _ in range(5000)
        ]
        frames.append("data: [DONE]\n\n")
        t0 = time.perf_counter()
        comp = sse_chunks_to_chat_completion(frames)
        elapsed = time.perf_counter() - t0
        self.assertEqual(len(comp["choices"][0]["message"]["content"]), 5000)
        self.assertLess(elapsed, 1.0, f"SSE parser performance regression: 5000 frames took {elapsed:.3f}s")


if __name__ == "__main__":
    unittest.main()
