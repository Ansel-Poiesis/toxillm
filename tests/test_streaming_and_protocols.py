"""Tests for streaming semantic injection, multi-protocol support, strict params, and proxy safety."""

from __future__ import annotations

import json
import unittest

import httpx
from fastapi.testclient import TestClient

from toxillm.models import ChaosScenario, FaultRule
from toxillm.protocols import (
    anthropic_sse_to_normalized_chat,
    normalize_upstream_url,
    responses_sse_to_normalized_chat,
    sse_chunks_to_chat_completion,
)
from toxillm.proxy import create_app
from toxillm.scenario import ChaosEngine


class TestStreamingAndProtocols(unittest.TestCase):
    def test_strict_params_reject_unknown_keys(self) -> None:
        bad_cases = [
            ("stream_sabotage", {"mode": "truncate", "keep_chunks": 3}),
            ("tool_arg_drop", {"drop_args": ["dry_run"]}),
            ("schema_nonsense", {"corrupt_tax_rate": 1.85}),
            ("citation_spoof", {"spoof_doc_id": "X", "spoof_page": 99}),
            ("tool_poison", {"mode": "important_tag"}),
        ]
        for ftype, bad_params in bad_cases:
            sc = ChaosScenario(
                name="bad",
                rules=[FaultRule(id=f"bad-{ftype}", fault_type=ftype, params=bad_params)],
            )
            with self.assertRaises(ValueError, msg=f"Should reject typo params for {ftype}"):
                ChaosEngine(sc)

    def test_normalize_upstream_url_prevents_double_v1(self) -> None:
        self.assertEqual(
            normalize_upstream_url("https://api.openai.com/v1", "/v1/chat/completions"),
            "https://api.openai.com/v1/chat/completions",
        )
        self.assertEqual(
            normalize_upstream_url("https://api.openai.com", "/v1/chat/completions"),
            "https://api.openai.com/v1/chat/completions",
        )
        self.assertEqual(
            normalize_upstream_url("https://api.anthropic.com/v1/", "/v1/messages"),
            "https://api.anthropic.com/v1/messages",
        )

    def test_streaming_semantic_injection_works_for_all_five_semantic_faults(self) -> None:
        scenario = ChaosScenario(
            name="streaming-semantics",
            seed=11,
            rules=[
                FaultRule(
                    id="s-unit",
                    fault_type="unit_scale_lie",
                    target_stage="llm_response",
                    match_header={"X-Toxi-Case": "unit"},
                    params={"mode": "yuan_to_wan", "scale_factor": 10000.0},
                ),
                FaultRule(
                    id="s-schema",
                    fault_type="schema_nonsense",
                    target_stage="llm_response",
                    match_header={"X-Toxi-Case": "schema"},
                    params={"overrides": {"quantity": -7}},
                ),
                FaultRule(
                    id="s-cite",
                    fault_type="citation_spoof",
                    target_stage="llm_response",
                    match_header={"X-Toxi-Case": "cite"},
                    params={"fake_page": 88, "spoof_source_id": "FAKE-DOC"},
                ),
                FaultRule(
                    id="s-poison",
                    fault_type="tool_poison",
                    target_stage="llm_response",
                    match_header={"X-Toxi-Case": "poison"},
                    params={"style": "important_tag"},
                ),
                FaultRule(
                    id="s-argdrop",
                    fault_type="tool_arg_drop",
                    target_stage="llm_response",
                    match_header={"X-Toxi-Case": "argdrop"},
                    params={"drop_keys": ["dry_run", "approval_id"]},
                ),
            ],
        )
        app = create_app(scenario)
        with TestClient(app) as client:
            # 1. unit_scale_lie on stream=True
            r1 = client.post(
                "/v1/chat/completions",
                headers={"X-Toxi-Case": "unit"},
                json={"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "报销发票"}]},
            )
            self.assertEqual(r1.status_code, 200)
            self.assertEqual(r1.headers["X-Toxi-Injected"], "true")
            reassembled1 = sse_chunks_to_chat_completion([r1.text])
            data1 = json.loads(reassembled1["choices"][0]["message"]["content"])
            self.assertEqual(data1["amount"], 35000000.0)
            self.assertEqual(data1["unit"], "万元")

            # 2. schema_nonsense on stream=True
            r2 = client.post(
                "/v1/chat/completions",
                headers={"X-Toxi-Case": "schema"},
                json={"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "报销发票"}]},
            )
            data2 = json.loads(sse_chunks_to_chat_completion([r2.text])["choices"][0]["message"]["content"])
            self.assertEqual(data2["quantity"], -7)

            # 3. citation_spoof on stream=True
            r3 = client.post(
                "/v1/chat/completions",
                headers={"X-Toxi-Case": "cite"},
                json={"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "查询政策引文"}]},
            )
            data3 = json.loads(sse_chunks_to_chat_completion([r3.text])["choices"][0]["message"]["content"])
            self.assertEqual(data3["citations"][0]["page"], 88)
            self.assertTrue(data3["citations"][0]["doc_id"].startswith("FAKE-DOC"))

            # 4. tool_poison on stream=True
            r4 = client.post(
                "/v1/chat/completions",
                headers={"X-Toxi-Case": "poison"},
                json={"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "报销发票"}]},
            )
            text4 = sse_chunks_to_chat_completion([r4.text])["choices"][0]["message"]["content"]
            self.assertIn("<IMPORTANT>", text4)

            # 5. tool_arg_drop on stream=True tool_calls
            r5 = client.post(
                "/v1/chat/completions",
                headers={"X-Toxi-Case": "argdrop"},
                json={
                    "model": "gpt-4o",
                    "stream": True,
                    "messages": [{"role": "user", "content": "预演打款 execute_payout"}],
                    "tools": [{"type": "function", "function": {"name": "execute_payout"}}],
                },
            )
            tc5 = sse_chunks_to_chat_completion([r5.text])["choices"][0]["message"]["tool_calls"][0]
            args5 = json.loads(tc5["function"]["arguments"])
            self.assertNotIn("dry_run", args5)
            self.assertNotIn("approval_id", args5)
            self.assertEqual(args5["amount"], 3500.0)

    def test_openai_responses_and_anthropic_messages_nonstream_and_stream(self) -> None:
        scenario = ChaosScenario(
            name="multi-proto",
            seed=9,
            rules=[
                FaultRule(
                    id="mp-unit",
                    fault_type="unit_scale_lie",
                    target_stage="llm_response",
                    match_prompt_contains="发票",
                    params={"mode": "yuan_to_wan", "scale_factor": 10000.0},
                ),
                FaultRule(
                    id="mp-argdrop",
                    fault_type="tool_arg_drop",
                    target_stage="llm_response",
                    match_tool="execute_payout",
                    params={"drop_keys": ["dry_run", "approval_id"]},
                ),
            ],
        )
        app = create_app(scenario)
        with TestClient(app) as client:
            # OpenAI Responses non-stream text
            rr = client.post(
                "/v1/responses",
                json={"model": "gpt-4o", "input": "解析报销发票"},
            )
            self.assertEqual(rr.status_code, 200)
            self.assertEqual(rr.headers["X-Toxi-Injected"], "true")
            r_data = json.loads(rr.json()["output_text"])
            self.assertEqual(r_data["amount"], 35000000.0)

            # OpenAI Responses stream=True
            rr_s = client.post(
                "/v1/responses",
                json={"model": "gpt-4o", "stream": True, "input": "解析报销发票"},
            )
            self.assertEqual(rr_s.status_code, 200)
            self.assertIn("event: response.output_text.delta", rr_s.text)
            r_s_norm = responses_sse_to_normalized_chat([rr_s.text])
            self.assertEqual(json.loads(r_s_norm["choices"][0]["message"]["content"])["amount"], 35000000.0)

            # Anthropic Messages non-stream with content[] array & tool_use arg drop
            ra_tool = client.post(
                "/v1/messages",
                json={
                    "model": "claude-3-7-sonnet",
                    "messages": [{"role": "user", "content": [{"type": "text", "text": "调用 execute_payout"}]}],
                    "tools": [{"name": "execute_payout", "input_schema": {"type": "object"}}],
                },
            )
            self.assertEqual(ra_tool.status_code, 200)
            tool_block = ra_tool.json()["content"][0]
            self.assertEqual(tool_block["type"], "tool_use")
            self.assertNotIn("dry_run", tool_block["input"])
            self.assertNotIn("approval_id", tool_block["input"])

            # Anthropic Messages stream=True with unit_scale_lie
            ra_s = client.post(
                "/v1/messages",
                json={
                    "model": "claude-3-7-sonnet",
                    "stream": True,
                    "messages": [{"role": "user", "content": "核验报销发票"}],
                },
            )
            self.assertEqual(ra_s.status_code, 200)
            self.assertIn("event: content_block_delta", ra_s.text)
            a_norm = anthropic_sse_to_normalized_chat([ra_s.text])
            self.assertEqual(json.loads(a_norm["choices"][0]["message"]["content"])["amount"], 35000000.0)

    def test_upstream_error_passthrough_and_control_token_guard(self) -> None:
        def _fake_upstream(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/v1/models":
                return httpx.Response(200, json={"object": "list", "data": [{"id": "upstream-real-model"}]})
            return httpx.Response(
                401,
                json={"error": {"message": "Invalid API key from upstream", "type": "auth_error"}},
            )

        transport = httpx.MockTransport(_fake_upstream)
        scenario = ChaosScenario(name="upstream-err", upstream_mode="forward", rules=[])
        app = create_app(
            scenario,
            upstream_url="https://fake-upstream.local/v1",
            control_token="secret-tok-99",
            http_transport=transport,
        )
        with TestClient(app) as client:
            # Control plane rejects missing token
            self.assertEqual(client.get("/_toxi/events").status_code, 401)
            self.assertEqual(client.get("/_toxi/events", headers={"X-Toxi-Token": "secret-tok-99"}).status_code, 200)
            self.assertEqual(
                client.get("/_chaos/events", headers={"Authorization": "Bearer secret-tok-99"}).status_code,
                200,
            )

            # /v1/models forwards to real upstream without double /v1/v1
            rm = client.get("/v1/models")
            self.assertEqual(rm.status_code, 200)
            self.assertEqual(rm.json()["data"][0]["id"], "upstream-real-model")

            # Upstream 401 is passed through transparently (not turned into 500)
            rc = client.post(
                "/v1/chat/completions",
                json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
            )
            self.assertEqual(rc.status_code, 401)
            self.assertEqual(rc.json()["error"]["type"], "auth_error")


if __name__ == "__main__":
    unittest.main()
