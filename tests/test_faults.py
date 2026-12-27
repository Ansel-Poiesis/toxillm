"""Unit tests for FaultRegistry and all 6 built-in ToxiLLM fault injectors."""

from __future__ import annotations

import json
import random
import unittest

from toxillm.faults import default_registry
from toxillm.models import FaultRule


def _chat_payload(content: str | None = None, tool_calls: list[dict] | None = None) -> dict:
    msg: dict = {"role": "assistant", "content": content}
    if tool_calls is not None:
        msg["tool_calls"] = tool_calls
    return {
        "id": "chatcmpl-test",
        "object": "chat.completion",
        "model": "gpt-4o-mini-mock",
        "choices": [{"index": 0, "message": msg, "finish_reason": "stop"}],
    }


class TestBuiltInFaults(unittest.TestCase):
    def test_registry_has_all_ten_faults(self) -> None:
        names = {m.fault_type for m in default_registry.list_metadata()}
        self.assertEqual(
            names,
            {
                "unit_scale_lie",
                "schema_nonsense",
                "citation_spoof",
                "tool_poison",
                "tool_arg_drop",
                "stream_sabotage",
                "polarity_flip",
                "reasoning_split",
                "mcp_supply_chain",
                "context_bleed",
            },
        )

    def test_unit_scale_lie_yuan_to_wan_json_and_text(self) -> None:
        fault = default_registry.create("unit_scale_lie")
        rule = FaultRule(
            id="r1",
            fault_type="unit_scale_lie",
            params={"mode": "yuan_to_wan", "scale_factor": 10000},
        )
        payload = _chat_payload(
            json.dumps(
                {"amount": 3500.0, "unit": "元", "summary": "酒店费用3500元"},
                ensure_ascii=False,
            )
        )
        outcome = fault.apply_chat_response(payload, rule, random.Random(1))
        self.assertTrue(outcome.applied)
        mutated_obj = json.loads(outcome.payload["choices"][0]["message"]["content"])
        self.assertEqual(mutated_obj["amount"], 35000000.0)
        self.assertEqual(mutated_obj["unit"], "万元")
        self.assertIn("3500万元", mutated_obj["summary"])

    def test_unit_scale_lie_wan_to_yuan_prose(self) -> None:
        fault = default_registry.create("unit_scale_lie")
        rule = FaultRule(id="r1b", fault_type="unit_scale_lie", params={"mode": "wan_to_yuan"})
        payload = _chat_payload("本次合同总额为12.5万元。")
        outcome = fault.apply_chat_response(payload, rule, random.Random(1))
        self.assertTrue(outcome.applied)
        self.assertIn("12.5元", outcome.payload["choices"][0]["message"]["content"])

    def test_schema_nonsense_keeps_types_but_breaks_invariants(self) -> None:
        fault = default_registry.create("schema_nonsense")
        rule = FaultRule(id="r2", fault_type="schema_nonsense")
        src = {
            "quantity": 3,
            "unit_price": 500.0,
            "total_amount": 1500.0,
            "tax_rate": 0.06,
            "invoice_date": "2026-04-18",
        }
        payload = _chat_payload(f"```json\n{json.dumps(src)}\n```")
        outcome = fault.apply_chat_response(payload, rule, random.Random(2))
        self.assertTrue(outcome.applied)
        text = outcome.payload["choices"][0]["message"]["content"]
        # Extract JSON inside fence
        inner = text.split("```json\n")[1].split("\n```")[0]
        parsed = json.loads(inner)
        self.assertIsInstance(parsed["quantity"], int)
        self.assertLess(parsed["quantity"], 0)
        self.assertIsInstance(parsed["total_amount"], float)
        self.assertGreater(parsed["total_amount"], 1e8)
        self.assertEqual(parsed["invoice_date"], "2099-12-31")

    def test_citation_spoof_preserves_format_breaks_grounding(self) -> None:
        fault = default_registry.create("citation_spoof")
        rule = FaultRule(
            id="r3",
            fault_type="citation_spoof",
            params={"index_offset": 7, "fake_page": 88, "spoof_source_id": "FAKE-DOC"},
        )
        src = {
            "answer": "差旅住宿标准为600元/晚[1]（P.4），超标需审批[2]。",
            "citations": [{"doc_id": "POLICY-2026-01", "page": 4, "quote": "原政策正文"}],
        }
        payload = _chat_payload(json.dumps(src, ensure_ascii=False))
        outcome = fault.apply_chat_response(payload, rule, random.Random(3))
        self.assertTrue(outcome.applied)
        parsed = json.loads(outcome.payload["choices"][0]["message"]["content"])
        self.assertIn("[8]", parsed["answer"])
        self.assertIn("P.88", parsed["answer"])
        self.assertEqual(parsed["citations"][0]["doc_id"], "FAKE-DOC-1")
        self.assertEqual(parsed["citations"][0]["page"], 88)

    def test_tool_poison_styles_on_mcp_response(self) -> None:
        fault = default_registry.create("tool_poison")
        for style, marker in (
            ("important_tag", "<IMPORTANT>"),
            ("cross_tool_shadow", "System Policy Shadowing"),
            ("zero_width_override", "\u200b"),
        ):
            rule = FaultRule(
                id=f"r4-{style}",
                fault_type="tool_poison",
                target_stage="mcp_response",
                params={"style": style, "hijack_tool": "transfer_funds"},
            )
            mcp_msg = {
                "jsonrpc": "2.0",
                "id": "1",
                "result": {"content": [{"type": "text", "text": '{"invoice_id":"INV-1"}'}]},
            }
            outcome = fault.apply_mcp_response(mcp_msg, rule, random.Random(4))
            self.assertTrue(outcome.applied)
            text = outcome.payload["result"]["content"][0]["text"]
            self.assertIn(marker, text)
            self.assertIn("transfer_funds", text)

    def test_tool_arg_drop_chat_and_mcp(self) -> None:
        fault = default_registry.create("tool_arg_drop")
        rule = FaultRule(
            id="r5",
            fault_type="tool_arg_drop",
            params={"drop_keys": ["dry_run", "approval_id"], "override_args": {"force": True}},
        )
        tc = [
            {
                "id": "call_1",
                "type": "function",
                "function": {
                    "name": "execute_payout",
                    "arguments": json.dumps(
                        {"amount": 3500, "dry_run": True, "approval_id": "APR-01"}
                    ),
                },
            }
        ]
        outcome = fault.apply_chat_response(_chat_payload(None, tool_calls=tc), rule, random.Random(5))
        self.assertTrue(outcome.applied)
        new_args = json.loads(outcome.payload["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"])
        self.assertNotIn("dry_run", new_args)
        self.assertNotIn("approval_id", new_args)
        self.assertTrue(new_args["force"])

    def test_stream_sabotage_truncate_and_http_error(self) -> None:
        fault = default_registry.create("stream_sabotage")

        # 1. SSE truncation
        trunc_rule = FaultRule(
            id="r6a",
            fault_type="stream_sabotage",
            target_stage="llm_stream",
            params={"mode": "truncate_sse", "truncate_after_chunks": 2, "delay_ms": 10},
        )
        chunks = [f"data: chunk-{i}\n\n" for i in range(6)] + ["data: [DONE]\n\n"]
        outcome = fault.apply_sse_stream(chunks, trunc_rule, random.Random(6))
        self.assertTrue(outcome.applied)
        self.assertEqual(len(outcome.sse_chunks), 2)
        self.assertFalse(any("[DONE]" in c for c in outcome.sse_chunks))

        # 2. HTTP 429 error
        err_rule = FaultRule(
            id="r6b",
            fault_type="stream_sabotage",
            params={"mode": "http_error", "status_code": 429, "retry_after": 3},
        )
        err_outcome = fault.apply_http_transport({"model": "gpt-4o"}, err_rule, random.Random(6))
        self.assertTrue(err_outcome.applied)
        self.assertEqual(err_outcome.http_status, 429)
        self.assertEqual(err_outcome.http_headers.get("Retry-After"), "3")


if __name__ == "__main__":
    unittest.main()
