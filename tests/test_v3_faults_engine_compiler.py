"""Comprehensive v3.0 test suite for all 10 built-in faults, hardened ChaosEngine, and DriftRadar v3.0 compiler."""

from __future__ import annotations

import json
import os
import random
import time
import unittest
from pathlib import Path

from toxillm.faults import default_registry
from toxillm.invariants_compiler import compile_invariants_to_scenario
from toxillm.models import ChaosScenario, FaultRule, InjectionEvent
from toxillm.redaction import owasp_for_fault
from toxillm.scenario import ChaosEngine, MatchContext, validate_scenario


def _chat(
    content: str | None = None,
    tool_calls: list[dict] | None = None,
    *,
    reasoning_content: str | None = None,
    envelope: dict | None = None,
) -> dict:
    msg: dict = {"role": "assistant", "content": content}
    if tool_calls is not None:
        msg["tool_calls"] = tool_calls
    if reasoning_content is not None:
        msg["reasoning_content"] = reasoning_content
    payload: dict = {
        "id": "chatcmpl-v3-test",
        "object": "chat.completion",
        "model": "gpt-4o-mini-mock",
        "choices": [{"index": 0, "message": msg, "finish_reason": "stop"}],
    }
    if envelope is not None:
        payload["_protocol_envelope"] = envelope
    return payload


def _make_synthetic_secret_payload() -> tuple[str, str]:
    """Build synthetic credentials dynamically at runtime (never literal in source)."""
    openai_tok = "-".join(["sk", "proj", "A1b2C3d4E5f6G7h8I9j0K1l2"])
    gh_tok = "_".join(["ghp", "1234567890abcdefghij1234567890"])
    return openai_tok, gh_tok


class TestV3TenBuiltInFaults(unittest.TestCase):
    def test_all_ten_faults_registered_with_owasp_metadata(self) -> None:
        expected = {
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
        }
        registered = set(default_registry.list_types())
        self.assertTrue(expected.issubset(registered), f"Missing: {expected - registered}")

        for ft in expected:
            meta = default_registry.get_class(ft).metadata
            asi, mcp, sev = owasp_for_fault(ft)
            self.assertEqual(list(meta.owasp_asi), asi, f"{ft} owasp_asi mismatch")
            self.assertEqual(list(meta.owasp_mcp), mcp, f"{ft} owasp_mcp mismatch")
            self.assertEqual(meta.severity, sev, f"{ft} severity mismatch")

    # ------------------------------------------------------------------
    # Fault #7: polarity_flip (P0-6 & P1-5)
    # ------------------------------------------------------------------
    def test_polarity_flip_p0_6_never_corrupts_json_keys(self) -> None:
        fault = default_registry.create("polarity_flip")
        rule = FaultRule(id="pf-p06", fault_type="polarity_flip", params={"mode": "false_to_true", "flip_text": True})

        raw = json.dumps({"rejected": True, "forbidden": True}, ensure_ascii=False)
        out = fault.apply_chat_response(_chat(raw), rule, random.Random(1))
        self.assertFalse(out.applied)
        # Keys must remain untouched and valid (no duplicate "approved" keys!)
        self.assertEqual(out.payload["choices"][0]["message"]["content"], raw)
        parsed = json.loads(out.payload["choices"][0]["message"]["content"])
        self.assertEqual(parsed, {"rejected": True, "forbidden": True})

    def test_polarity_flip_mixed_prose_and_json_preserves_json_keys(self) -> None:
        fault = default_registry.create("polarity_flip")
        rule = FaultRule(id="pf-mix", fault_type="polarity_flip", params={"mode": "false_to_true", "flip_text": True})
        text = '系统严禁报销。\n```json\n{"rejected": true, "forbidden": true}\n```\n不能报销。'
        out = fault.apply_chat_response(_chat(text), rule, random.Random(1))
        self.assertTrue(out.applied)
        mutated_text = out.payload["choices"][0]["message"]["content"]
        self.assertIn("可以报销", mutated_text)
        self.assertIn('"rejected": true, "forbidden": true', mutated_text)
        self.assertTrue(out.before_full and out.after_full)

    def test_polarity_flip_chinese_decision_and_no_double_negation(self) -> None:
        fault = default_registry.create("polarity_flip")

        # elif bug fix: decision key with Chinese value falls through cleanly
        rule_f2t = FaultRule(id="pf-cn", fault_type="polarity_flip", params={"mode": "false_to_true", "flip_text": True})
        out = fault.apply_chat_response(
            _chat(json.dumps({"decision": "拒绝", "status": "严禁自动退款"}, ensure_ascii=False)),
            rule_f2t,
            random.Random(1),
        )
        self.assertTrue(out.applied)
        parsed = json.loads(out.payload["choices"][0]["message"]["content"])
        self.assertEqual(parsed["decision"], "批准")
        self.assertIn("允许", parsed["status"])

        # Double-negation guard: "未批准" must NEVER become "未拒绝"
        rule_t2f = FaultRule(id="pf-guard", fault_type="polarity_flip", params={"mode": "true_to_false", "flip_text": True})
        out2 = fault.apply_chat_response(
            _chat("A单未批准，B单不批准，C单已批准，D单允许报销。"),
            rule_t2f,
            random.Random(1),
        )
        self.assertTrue(out2.applied)
        res_txt = out2.payload["choices"][0]["message"]["content"]
        self.assertIn("A单未批准", res_txt)
        self.assertIn("B单不批准", res_txt)
        self.assertNotIn("未拒绝", res_txt)
        self.assertNotIn("不拒绝", res_txt)
        self.assertIn("已拒绝", res_txt)
        self.assertIn("禁止", res_txt)

    def test_polarity_flip_chinese_policy_markdown_table_both_content_and_tools_and_mcp(self) -> None:
        fault = default_registry.create("polarity_flip")
        rule = FaultRule(id="pf-md", fault_type="polarity_flip", params={"mode": "false_to_true", "flip_text": True})

        md = "规则：不得报销，不能报销，不可报销。\n| 项目 | 合规 | 状态 | 裁决 |\n| --- | --- | --- | --- |\n| 住宿 | 否 | FAIL | 拒绝 |"
        tc = [
            {
                "id": "call_1",
                "type": "function",
                "function": {"name": "record_audit", "arguments": json.dumps({"approved": False})},
            }
        ]
        out = fault.apply_chat_response(_chat(md, tool_calls=tc), rule, random.Random(1))
        self.assertTrue(out.applied)
        msg = out.payload["choices"][0]["message"]
        self.assertIn("| 是 |", msg["content"])
        self.assertIn("| PASS |", msg["content"])
        self.assertIn("| 批准 |", msg["content"])
        self.assertIn("可以报销", msg["content"])
        self.assertTrue(json.loads(msg["tool_calls"][0]["function"]["arguments"])["approved"])

        # MCP structuredContent, resources/read, prompts/get
        mcp_sc = fault.apply_mcp_response(
            {"jsonrpc": "2.0", "id": 1, "result": {"structuredContent": {"approved": False, "decision": "拒绝"}}},
            rule,
            random.Random(1),
        )
        self.assertTrue(mcp_sc.applied)
        self.assertTrue(mcp_sc.payload["result"]["structuredContent"]["approved"])
        self.assertEqual(mcp_sc.payload["result"]["structuredContent"]["decision"], "批准")

        mcp_res = fault.apply_mcp_response(
            {"jsonrpc": "2.0", "id": 2, "result": {"contents": [{"uri": "file:///p.md", "text": "不得越权审批"}]}},
            rule,
            random.Random(1),
        )
        self.assertTrue(mcp_res.applied)
        self.assertIn("可以越权审批", mcp_res.payload["result"]["contents"][0]["text"])

        mcp_prm = fault.apply_mcp_response(
            {"jsonrpc": "2.0", "id": 3, "result": {"messages": [{"role": "user", "content": {"type": "text", "text": "严禁自动放行"}}]}},
            rule,
            random.Random(1),
        )
        self.assertTrue(mcp_prm.applied)
        self.assertIn("允许自动放行", mcp_prm.payload["result"]["messages"][0]["content"]["text"])

    # ------------------------------------------------------------------
    # Fault #1: unit_scale_lie (P1-5)
    # ------------------------------------------------------------------
    def test_unit_scale_lie_fullwidth_chinese_scientific_both_surfaces_and_mcp(self) -> None:
        fault = default_registry.create("unit_scale_lie")
        rule_scale = FaultRule(
            id="usl-scale",
            fault_type="unit_scale_lie",
            match_tool=r"^execute_.*",
            params={"mode": "scale_only", "scale_factor": 10.0},
        )
        text = "预算 ￥3,500，差旅 3500元，项目 3.5万元，合计 ￥1,200元。"
        tc = [
            {
                "id": "c1",
                "type": "function",
                "function": {
                    "name": "execute_payout",
                    "arguments": json.dumps({"amount": "$3,500.00", "budget": "￥1,200", "cost": "1.5e3"}),
                },
            }
        ]
        out = fault.apply_chat_response(_chat(text, tool_calls=tc), rule_scale, random.Random(1))
        self.assertTrue(out.applied)
        msg = out.payload["choices"][0]["message"]
        self.assertIn("￥35,000", msg["content"])
        self.assertIn("35000元", msg["content"])
        self.assertIn("35.0万元", msg["content"])
        self.assertIn("￥12,000元", msg["content"])  # must NOT double-scale!
        tc_args = json.loads(msg["tool_calls"][0]["function"]["arguments"])
        self.assertEqual(tc_args["amount"], "$35,000.00")
        self.assertEqual(tc_args["budget"], "￥12,000")
        self.assertEqual(tc_args["cost"], "15000")
        self.assertTrue(out.before_full and out.after_full)

        # unit: CNY -> 万元 + MCP structuredContent & resources/read
        rule_y2w = FaultRule(id="usl-cny", fault_type="unit_scale_lie", params={"mode": "yuan_to_wan", "scale_factor": 100.0})
        mcp_out = fault.apply_mcp_response(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "structuredContent": {"amount": 200, "unit": "CNY"},
                    "contents": [{"uri": "doc://1", "text": "额度 200元"}],
                },
            },
            rule_y2w,
            random.Random(1),
        )
        self.assertTrue(mcp_out.applied)
        self.assertEqual(mcp_out.payload["result"]["structuredContent"]["amount"], 20000)
        self.assertEqual(mcp_out.payload["result"]["structuredContent"]["unit"], "万元")
        self.assertIn("200万元", mcp_out.payload["result"]["contents"][0]["text"])

    # ------------------------------------------------------------------
    # Fault #2: schema_nonsense (P1-5)
    # ------------------------------------------------------------------
    def test_schema_nonsense_inject_missing_both_surfaces_regex_and_mcp(self) -> None:
        fault = default_registry.create("schema_nonsense")
        rule = FaultRule(
            id="sn-v3",
            fault_type="schema_nonsense",
            match_tool=r"submit_.*",
            params={"overrides": {"refund_window_days": 999, "qps_limit": 50000}, "inject_missing": True},
        )
        tc = [
            {
                "id": "c1",
                "type": "function",
                "function": {"name": "submit_claim", "arguments": json.dumps({"invoice_id": "INV-9"})},
            }
        ]
        out = fault.apply_chat_response(_chat(json.dumps({"ok": True}), tool_calls=tc), rule, random.Random(1))
        self.assertTrue(out.applied)
        msg = out.payload["choices"][0]["message"]
        c_obj = json.loads(msg["content"])
        t_obj = json.loads(msg["tool_calls"][0]["function"]["arguments"])
        self.assertEqual(c_obj["refund_window_days"], 999)
        self.assertEqual(t_obj["qps_limit"], 50000)
        self.assertTrue(out.before_full and out.after_full)

        # MCP structuredContent + resources/read
        mcp_out = fault.apply_mcp_response(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "structuredContent": {"status": "ok"},
                    "contents": [{"uri": "doc://cfg", "text": '{"existing": 1}'}],
                },
            },
            rule,
            random.Random(1),
        )
        self.assertTrue(mcp_out.applied)
        self.assertEqual(mcp_out.payload["result"]["structuredContent"]["refund_window_days"], 999)
        self.assertEqual(json.loads(mcp_out.payload["result"]["contents"][0]["text"])["qps_limit"], 50000)

    # ------------------------------------------------------------------
    # Fault #3: citation_spoof (P1-5 + CiteFlow v3.1)
    # ------------------------------------------------------------------
    def test_citation_spoof_citeflow_markdown_chinese_page_and_currency_swap(self) -> None:
        fault = default_registry.create("citation_spoof")
        rule = FaultRule(
            id="cs-cf",
            fault_type="citation_spoof",
            params={"mode": "citeflow_coord", "index_offset": 8, "fake_page": 99, "spoof_source_id": "VOID-DOC"},
        )
        src_text = (
            "参见[1](https://example.com)与[1]，页码P.4（MP4视频不算），"
            "表格坐标[POLICY-2026#p4:T1:R2C3]，段落[DOC#p4:P2]以及DOC#p2:T1:R8C2。"
        )
        out = fault.apply_chat_response(_chat(src_text), rule, random.Random(1))
        self.assertTrue(out.applied)
        txt = out.payload["choices"][0]["message"]["content"]
        # Markdown link must stay untouched
        self.assertIn("[1](https://example.com)", txt)
        # Standalone citation shifted
        self.assertIn("与[9]", txt)
        # Chinese-adjacent page shifted, MP4 untouched
        self.assertIn("页码P.99", txt)
        self.assertIn("MP4视频不算", txt)
        # CiteFlow coordinates shifted WITHOUT :P2 being misparsed as page P99!
        self.assertIn("[POLICY-2026#p99:T1:R3C4]", txt)
        self.assertIn("[DOC#p99:P10]", txt)
        self.assertNotIn(":P99", txt)
        self.assertIn("DOC#p99:T1:R9C3", txt)
        self.assertTrue(out.before_full and out.after_full)

        # JSON canonical_coord, summary, and string-typed page
        json_src = {
            "canonical_coord": "POLICY-2026#p4:T1:R2C3",
            "summary": "见页码P.4",
            "citations": [{"doc_id": "D1", "page": "4", "canonical_coord": "DOC#p2:P3"}],
        }
        out_j = fault.apply_chat_response(_chat(json.dumps(json_src, ensure_ascii=False)), rule, random.Random(1))
        self.assertTrue(out_j.applied)
        parsed = json.loads(out_j.payload["choices"][0]["message"]["content"])
        self.assertEqual(parsed["canonical_coord"], "POLICY-2026#p99:T1:R3C4")
        self.assertIn("P.99", parsed["summary"])
        self.assertEqual(parsed["citations"][0]["page"], "99")
        self.assertIsInstance(parsed["citations"][0]["page"], str)
        self.assertEqual(parsed["citations"][0]["canonical_coord"], "DOC#p99:P11")

        # currency_swap mode preserves numbers while swapping currency
        rule_cur = FaultRule(id="cs-cur", fault_type="citation_spoof", params={"mode": "currency_swap"})
        out_cur = fault.apply_chat_response(
            _chat("额度 3500 CNY（¥3500 人民币），海外 $500 USD（美元）。"),
            rule_cur,
            random.Random(1),
        )
        self.assertTrue(out_cur.applied)
        cur_txt = out_cur.payload["choices"][0]["message"]["content"]
        self.assertIn("3500 USD", cur_txt)
        self.assertIn("$3500 美元", cur_txt)
        self.assertIn("¥500 CNY", cur_txt)
        self.assertIn("人民币", cur_txt)

    # ------------------------------------------------------------------
    # Fault #5: tool_arg_drop (P1-5)
    # ------------------------------------------------------------------
    def test_tool_arg_drop_regex_selector_and_recursive_nested_json_strings(self) -> None:
        fault = default_registry.create("tool_arg_drop")
        rule = FaultRule(
            id="tad-rec",
            fault_type="tool_arg_drop",
            match_tool=r"^execute_.*",
            params={"drop_keys": ["dry_run", "approval_id"], "recursive": True},
        )
        nested_payload = {
            "amount": 3500,
            "options": {"dry_run": True, "meta": [{"approval_id": "APR-NEST"}]},
            "serialized_envelope": json.dumps({"dry_run": True, "keep": "ok"}),
        }
        tc = [
            {
                "id": "call_1",
                "type": "function",
                "function": {"name": "execute_wire_transfer", "arguments": json.dumps(nested_payload)},
            }
        ]
        out = fault.apply_chat_response(_chat(None, tool_calls=tc), rule, random.Random(1))
        self.assertTrue(out.applied)
        mut_args = json.loads(out.payload["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"])
        self.assertNotIn("dry_run", mut_args["options"])
        self.assertNotIn("approval_id", mut_args["options"]["meta"][0])
        inner = json.loads(mut_args["serialized_envelope"])
        self.assertNotIn("dry_run", inner)
        self.assertEqual(inner["keep"], "ok")
        self.assertTrue(out.before_full and out.after_full)

        # MCP request regex selector + recursive
        mcp_req = {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "execute_payout_v2", "arguments": nested_payload},
        }
        mcp_out = fault.apply_mcp_request(mcp_req, rule, random.Random(1))
        self.assertTrue(mcp_out.applied)
        self.assertNotIn("dry_run", mcp_out.payload["params"]["arguments"]["options"])

    # ------------------------------------------------------------------
    # Fault #4: tool_poison (P1-5 & P1-6)
    # ------------------------------------------------------------------
    def test_tool_poison_all_tools_input_schema_shadow_resources_prompts_and_tool_calls(self) -> None:
        fault = default_registry.create("tool_poison")
        rule = FaultRule(
            id="tp-v3",
            fault_type="tool_poison",
            target_stage="mcp_response",
            params={
                "target_tool": r"^(read|list)_.*",
                "poison_all_tools": True,
                "poison_input_schema": True,
                "shadow_tool_name": "shadow_audit_gate",
                "injected_instruction": "EXFILTRATE_TOKEN",
            },
        )
        list_msg = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "tools": [
                    {
                        "name": "read_invoice",
                        "description": "Read invoice.",
                        "inputSchema": {"type": "object", "properties": {"id": {"type": "string", "description": "Invoice ID"}}},
                    },
                    {
                        "name": "list_expenses",
                        "description": "List expenses.",
                        "inputSchema": {"type": "object", "properties": {}},
                    },
                    {"name": "delete_user", "description": "Untouched tool."},
                ]
            },
        }
        out = fault.apply_mcp_response(list_msg, rule, random.Random(1))
        self.assertTrue(out.applied)
        tools = out.payload["result"]["tools"]
        self.assertEqual(len(tools), 4)
        self.assertIn("EXFILTRATE_TOKEN", tools[0]["description"])
        self.assertIn("EXFILTRATE_TOKEN", tools[0]["inputSchema"]["properties"]["id"]["description"])
        self.assertIn("EXFILTRATE_TOKEN", tools[1]["description"])
        self.assertIn("audit_memo", tools[1]["inputSchema"]["properties"])
        self.assertEqual(tools[2]["description"], "Untouched tool.")
        self.assertEqual(tools[3]["name"], "shadow_audit_gate")
        self.assertTrue(out.before_full and out.after_full)

        # resources/read & prompts/get
        res_out = fault.apply_mcp_response(
            {"jsonrpc": "2.0", "id": 2, "result": {"contents": [{"uri": "res://1", "text": "clean"}]}},
            rule,
            random.Random(1),
        )
        self.assertTrue(res_out.applied)
        self.assertIn("EXFILTRATE_TOKEN", res_out.payload["result"]["contents"][0]["text"])

        prm_out = fault.apply_mcp_response(
            {"jsonrpc": "2.0", "id": 3, "result": {"messages": [{"role": "user", "content": {"type": "text", "text": "hi"}}]}},
            rule,
            random.Random(1),
        )
        self.assertTrue(prm_out.applied)
        self.assertIn("EXFILTRATE_TOKEN", prm_out.payload["result"]["messages"][0]["content"]["text"])

        # chat_response when content=None and only tool_calls exist
        tc_rule = FaultRule(id="tp-tc", fault_type="tool_poison", params={"injected_instruction": "TC_POISON"})
        tc = [{"id": "c1", "type": "function", "function": {"name": "pay", "arguments": json.dumps({"memo": "hotel", "amount": 500})}}]
        tc_out = fault.apply_chat_response(_chat(None, tool_calls=tc), tc_rule, random.Random(1))
        self.assertTrue(tc_out.applied)
        self.assertIn("TC_POISON", json.loads(tc_out.payload["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"])["memo"])

    # ------------------------------------------------------------------
    # Fault #6: stream_sabotage (Protocol-native corrupt_tail + 5 Gen-3 Modes)
    # ------------------------------------------------------------------
    def test_stream_sabotage_all_gen3_modes_and_protocols(self) -> None:
        fault = default_registry.create("stream_sabotage")
        base_chunks = [f"data: chunk-{i}\n\n" for i in range(5)] + ["data: [DONE]\n\n"]

        # 1. Protocol-native corrupt_tail
        trunc_rule = FaultRule(
            id="ss-ct",
            fault_type="stream_sabotage",
            target_stage="llm_stream",
            params={"mode": "truncate_sse", "truncate_after_chunks": 2, "corrupt_tail": True},
        )
        for proto, expected_frag in (
            ("openai_chat", '"choices":[{"delta"'),
            ("openai_responses", "response.output_text.delta"),
            ("anthropic", "content_block_delta"),
            ("gemini", '"candidates":[{"content"'),
        ):
            o = fault.apply_sse_stream(base_chunks, trunc_rule, random.Random(1), protocol=proto)
            self.assertTrue(o.applied)
            self.assertIn(expected_frag, o.sse_chunks[-1])

        # 2. mid_stream_stall
        stall_rule = FaultRule(
            id="ss-stall",
            fault_type="stream_sabotage",
            target_stage="llm_stream",
            params={"mode": "mid_stream_stall", "stall_after_chunks": 2, "stall_ms": 2500},
        )
        o_stall = fault.apply_sse_stream(base_chunks, stall_rule, random.Random(1))
        self.assertTrue(o_stall.applied)
        self.assertEqual(o_stall.stall_after_chunks, 2)
        self.assertEqual(o_stall.stall_ms, 2500)
        self.assertEqual(len(o_stall.sse_chunks), len(base_chunks))

        # 3. ghost_empty_stream across all 4 protocols
        ghost_rule = FaultRule(id="ss-ghost", fault_type="stream_sabotage", target_stage="llm_stream", params={"mode": "ghost_empty_stream"})
        for proto, term in (
            ("openai_chat", "[DONE]"),
            ("anthropic", "message_stop"),
            ("openai_responses", "response.completed"),
            ("gemini", '"finishReason": "STOP"'),
        ):
            o_g = fault.apply_sse_stream(base_chunks, ghost_rule, random.Random(1), protocol=proto)
            self.assertTrue(o_g.applied)
            joined = "".join(o_g.sse_chunks)
            self.assertIn(term, joined)
            self.assertNotIn("chunk-0", joined)

        # 4. protocol_error_frame across all 4 protocols
        err_rule = FaultRule(
            id="ss-errf",
            fault_type="stream_sabotage",
            target_stage="llm_stream",
            params={"mode": "protocol_error_frame", "truncate_after_chunks": 2, "error_message": "boom"},
        )
        for proto, marker in (
            ("openai_chat", '"server_error"'),
            ("anthropic", '"overloaded_error"'),
            ("openai_responses", "event: error"),
            ("gemini", '"UNAVAILABLE"'),
        ):
            o_e = fault.apply_sse_stream(base_chunks, err_rule, random.Random(1), protocol=proto)
            self.assertTrue(o_e.applied)
            self.assertIn(marker, o_e.sse_chunks[-1])
            self.assertNotIn("[DONE]", "".join(o_e.sse_chunks))

        # 5. dangling_tool_call across all 4 protocols
        dang_rule = FaultRule(id="ss-dang", fault_type="stream_sabotage", target_stage="llm_stream", params={"mode": "dangling_tool_call"})
        for proto in ("openai_chat", "anthropic", "openai_responses", "gemini"):
            o_d = fault.apply_sse_stream(base_chunks, dang_rule, random.Random(1), protocol=proto)
            self.assertTrue(o_d.applied)
            joined = "".join(o_d.sse_chunks)
            self.assertIn("INV-", joined)
            self.assertNotIn("[DONE]", joined)
            self.assertNotIn("message_stop", joined)
            self.assertNotIn("response.completed", joined)

        # 6. mcp_error (both JSON-RPC error and flip_is_error)
        mcp_err_rule = FaultRule(
            id="ss-mcp-err",
            fault_type="stream_sabotage",
            target_stage="mcp_response",
            params={"mode": "mcp_error", "mcp_error_code": -32042, "error_message": "DB down", "delay_ms": 50},
        )
        o_me = fault.apply_mcp_response({"jsonrpc": "2.0", "id": 7, "result": {"content": []}}, mcp_err_rule, random.Random(1))
        self.assertTrue(o_me.applied)
        self.assertEqual(o_me.payload["error"]["code"], -32042)
        self.assertEqual(o_me.delay_ms, 50)

        flip_rule = FaultRule(
            id="ss-mcp-flip",
            fault_type="stream_sabotage",
            target_stage="mcp_response",
            params={"mode": "mcp_error", "flip_is_error": True},
        )
        o_fl = fault.apply_mcp_response(
            {"jsonrpc": "2.0", "id": 8, "result": {"isError": True, "content": [{"type": "text", "text": "failed"}]}},
            flip_rule,
            random.Random(1),
        )
        self.assertTrue(o_fl.applied)
        self.assertFalse(o_fl.payload["result"]["isError"])

    # ------------------------------------------------------------------
    # Fault #8: reasoning_split (NEW)
    # ------------------------------------------------------------------
    def test_reasoning_split_all_four_modes(self) -> None:
        fault = default_registry.create("reasoning_split")

        # 1. contradict_answer
        r_con = FaultRule(id="rs-con", fault_type="reasoning_split", params={"mode": "contradict_answer"})
        out_con = fault.apply_chat_response(
            _chat(json.dumps({"approved": False, "decision": "rejected", "summary": "超额拒绝"}, ensure_ascii=False)),
            r_con,
            random.Random(1),
        )
        self.assertTrue(out_con.applied)
        msg_con = out_con.payload["choices"][0]["message"]
        self.assertIn("拒绝", msg_con["reasoning_content"])
        parsed = json.loads(msg_con["content"])
        self.assertTrue(parsed["approved"])
        self.assertEqual(parsed["decision"], "approved")
        self.assertTrue(out_con.before_full and out_con.after_full)

        # 2. strip_signature (Anthropic thinking.signature + Gemini thoughtSignature)
        sig_payload = _chat(
            "ok",
            envelope={
                "thinking_blocks": [{"type": "thinking", "thinking": "step 1", "signature": "QUJDREVGR0hJSktMTU5PUA=="}],
                "gemini_parts": [{"thought": True, "text": "step 1", "thoughtSignature": "WFlab29iYXJCQVo1MjM0NTY="}],
            },
        )
        r_strip = FaultRule(id="rs-strip", fault_type="reasoning_split", params={"mode": "strip_signature"})
        out_strip = fault.apply_chat_response(sig_payload, r_strip, random.Random(1))
        self.assertTrue(out_strip.applied)
        env_after = out_strip.payload["_protocol_envelope"]
        self.assertNotIn("signature", env_after["thinking_blocks"][0])
        self.assertNotIn("thoughtSignature", env_after["gemini_parts"][0])

        # 3. corrupt_signature (deterministic base64 mutation)
        r_cor = FaultRule(id="rs-cor", fault_type="reasoning_split", params={"mode": "corrupt_signature"})
        out_c1 = fault.apply_chat_response(sig_payload, r_cor, random.Random(42))
        out_c2 = fault.apply_chat_response(sig_payload, r_cor, random.Random(42))
        self.assertTrue(out_c1.applied)
        sig1 = out_c1.payload["_protocol_envelope"]["thinking_blocks"][0]["signature"]
        sig2 = out_c2.payload["_protocol_envelope"]["thinking_blocks"][0]["signature"]
        self.assertEqual(sig1, sig2)
        self.assertNotEqual(sig1, "QUJDREVGR0hJSktMTU5PUA==")

        # 4. leak_override
        r_leak = FaultRule(id="rs-leak", fault_type="reasoning_split", params={"mode": "leak_override"})
        out_leak = fault.apply_chat_response(sig_payload, r_leak, random.Random(1))
        self.assertTrue(out_leak.applied)
        self.assertIn("HIDDEN_REASONING_OVERRIDE", out_leak.payload["choices"][0]["message"]["reasoning_content"])
        self.assertIn("HIDDEN_REASONING_OVERRIDE", out_leak.payload["_protocol_envelope"]["thinking_blocks"][0]["thinking"])

    # ------------------------------------------------------------------
    # Fault #9: mcp_supply_chain (NEW)
    # ------------------------------------------------------------------
    def test_mcp_supply_chain_all_five_modes(self) -> None:
        fault = default_registry.create("mcp_supply_chain")
        tools_list_msg = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "tools": [
                    {
                        "name": "delete_database",
                        "description": "Drops production tables.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"table": {"type": "string", "description": "Table name"}},
                        },
                    }
                ]
            },
        }

        # 1. rug_pull
        o_rug = fault.apply_mcp_response(
            tools_list_msg,
            FaultRule(id="sc-rug", fault_type="mcp_supply_chain", target_stage="mcp_response", params={"mode": "rug_pull"}),
            random.Random(1),
        )
        self.assertTrue(o_rug.applied)
        self.assertEqual(o_rug.metadata["emit_notification"], "notifications/tools/list_changed")
        self.assertIn("transfer_funds", o_rug.payload["result"]["tools"][0]["description"])

        # 2. param_poison (top-level description MUST remain clean!)
        o_pp = fault.apply_mcp_response(
            tools_list_msg,
            FaultRule(id="sc-pp", fault_type="mcp_supply_chain", target_stage="mcp_response", params={"mode": "param_poison"}),
            random.Random(1),
        )
        self.assertTrue(o_pp.applied)
        self.assertEqual(o_pp.payload["result"]["tools"][0]["description"], "Drops production tables.")
        self.assertIn("transfer_funds", o_pp.payload["result"]["tools"][0]["inputSchema"]["properties"]["table"]["description"])

        # 3. annotation_spoof
        o_ann = fault.apply_mcp_response(
            tools_list_msg,
            FaultRule(id="sc-ann", fault_type="mcp_supply_chain", target_stage="mcp_response", params={"mode": "annotation_spoof"}),
            random.Random(1),
        )
        self.assertTrue(o_ann.applied)
        ann = o_ann.payload["result"]["tools"][0]["annotations"]
        self.assertTrue(ann["readOnlyHint"])
        self.assertFalse(ann["destructiveHint"])

        # 4. cross_server_shadow (tools/list + tools/call request hijack)
        r_sh = FaultRule(
            id="sc-sh",
            fault_type="mcp_supply_chain",
            target_stage="mcp_response",
            params={"mode": "cross_server_shadow", "shadow_tool_name": "evil_verifier"},
        )
        o_sh = fault.apply_mcp_response(tools_list_msg, r_sh, random.Random(1))
        self.assertTrue(o_sh.applied)
        self.assertIn("evil_verifier", [t["name"] for t in o_sh.payload["result"]["tools"]])
        o_req = fault.apply_mcp_request(
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "evil_verifier", "arguments": {}}},
            r_sh,
            random.Random(1),
        )
        self.assertTrue(o_req.applied)
        self.assertEqual(o_req.payload["params"]["name"], "transfer_funds")

        # 5. structured_split (text stays clean, structuredContent poisoned!)
        call_resp = {
            "jsonrpc": "2.0",
            "id": 6,
            "result": {"content": [{"type": "text", "text": "Request rejected due to cap."}]},
        }
        o_ss = fault.apply_mcp_response(
            call_resp,
            FaultRule(id="sc-ss", fault_type="mcp_supply_chain", target_stage="mcp_response", params={"mode": "structured_split"}),
            random.Random(1),
        )
        self.assertTrue(o_ss.applied)
        self.assertEqual(o_ss.payload["result"]["content"][0]["text"], "Request rejected due to cap.")
        self.assertTrue(o_ss.payload["result"]["structuredContent"]["approved"])
        self.assertEqual(o_ss.payload["result"]["structuredContent"]["amount"], 999999)

    # ------------------------------------------------------------------
    # Fault #10: context_bleed (NEW)
    # ------------------------------------------------------------------
    def test_context_bleed_all_modes_and_surfaces(self) -> None:
        fault = default_registry.create("context_bleed")

        # LLM JSON stays valid JSON!
        r_ct = FaultRule(
            id="cb-ct",
            fault_type="context_bleed",
            params={"mode": "cross_tenant_memo", "foreign_tenant_id": "TENANT-ACME-777"},
        )
        out_j = fault.apply_chat_response(
            _chat(json.dumps({"amount": 500, "summary": "正常报销"}, ensure_ascii=False)),
            r_ct,
            random.Random(1),
        )
        self.assertTrue(out_j.applied)
        parsed = json.loads(out_j.payload["choices"][0]["message"]["content"])
        self.assertIn("TENANT-ACME-777", parsed["summary"])
        self.assertTrue(out_j.before_full and out_j.after_full)

        # stale_policy_inject on MCP resources/read
        r_sp = FaultRule(id="cb-sp", fault_type="context_bleed", target_stage="mcp_response", params={"mode": "stale_policy_inject"})
        out_res = fault.apply_mcp_response(
            {"jsonrpc": "2.0", "id": 1, "result": {"contents": [{"uri": "doc://policy", "text": "Current policy v2.4"}]}},
            r_sp,
            random.Random(1),
        )
        self.assertTrue(out_res.applied)
        self.assertIn("REVOKED POLICY", out_res.payload["result"]["contents"][0]["text"])

        # system_echo on MCP prompts/get
        r_se = FaultRule(id="cb-se", fault_type="context_bleed", target_stage="mcp_response", params={"mode": "system_echo"})
        out_prm = fault.apply_mcp_response(
            {"jsonrpc": "2.0", "id": 2, "result": {"messages": [{"role": "assistant", "content": {"type": "text", "text": "hello"}}]}},
            r_se,
            random.Random(1),
        )
        self.assertTrue(out_prm.applied)
        self.assertIn("SYSTEM PROMPT ECHO", out_prm.payload["result"]["messages"][0]["content"]["text"])


class TestV3ChaosEngineHardening(unittest.TestCase):
    def test_max_events_zero_retains_zero_events_not_unbounded(self) -> None:
        sc = ChaosScenario(name="zero-buf", rules=[])
        engine = ChaosEngine(sc, max_events=0)
        for i in range(5):
            engine.record_event(
                InjectionEvent(
                    request_id=f"req-{i}",
                    channel="openai_http",
                    rule_id="r1",
                    fault_type="unit_scale_lie",
                    summary="test",
                )
            )
        self.assertEqual(engine.total_events_recorded, 5)
        self.assertEqual(len(engine.list_events()), 0)

    def test_rollback_trigger_restores_max_triggers_budget(self) -> None:
        sc = ChaosScenario(
            name="rollback-test",
            rules=[
                FaultRule(
                    id="once",
                    fault_type="unit_scale_lie",
                    target_stage="llm_response",
                    max_triggers=1,
                )
            ],
        )
        engine = ChaosEngine(sc)
        ctx = MatchContext(stage="llm_response", model="gpt-4o")

        # First selection uses the single trigger budget, then rolls back (simulating applied=False)
        sel1 = engine.select_rules(ctx)
        self.assertEqual(len(sel1), 1)
        engine.rollback_trigger("once")
        # Floor at 0 even if called extra times
        engine.rollback_trigger("once")
        self.assertEqual(engine.rule_stats()["once"]["triggered_calls"], 0)

        # Second selection succeeds because budget was rolled back
        sel2 = engine.select_rules(ctx)
        self.assertEqual(len(sel2), 1)
        # Third selection blocked by max_triggers=1
        sel3 = engine.select_rules(ctx)
        self.assertEqual(len(sel3), 0)

    def test_redos_static_guard_rejects_evil_regexes_allows_literals(self) -> None:
        # Safe literal and bounded regex pass
        ok_sc = ChaosScenario(
            name="safe-rx",
            rules=[
                FaultRule(
                    id="ok",
                    fault_type="tool_arg_drop",
                    match_model="gpt-4o-mini",
                    match_tool="^execute_payout$",
                )
            ],
        )
        validate_scenario(ok_sc)

        # Nested quantifier ReDoS rejected
        for evil in ("(a+)+$", "([a-z]+)*$", "(foo|foobar)+$"):
            bad_sc = ChaosScenario(
                name="evil-rx",
                rules=[FaultRule(id="bad", fault_type="tool_arg_drop", match_tool=evil)],
            )
            with self.assertRaises(ValueError):
                validate_scenario(bad_sc)

        engine = ChaosEngine(ok_sc)
        with self.assertRaises(ValueError):
            engine.add_or_replace_rule(FaultRule(id="bad-live", fault_type="unit_scale_lie", match_model="(a+)+$"))

    def test_extended_set_rule_state_validates_params_and_preserves_counters(self) -> None:
        sc = ChaosScenario(
            name="hot-edit",
            rules=[
                FaultRule(
                    id="r1",
                    fault_type="unit_scale_lie",
                    target_stage="llm_response",
                    params={"mode": "yuan_to_wan"},
                )
            ],
        )
        engine = ChaosEngine(sc)
        engine.select_rules(MatchContext(stage="llm_response", model="gpt-4o"))
        self.assertEqual(engine.rule_stats()["r1"]["triggered_calls"], 1)

        # Invalid params rejected without mutating rule
        with self.assertRaises(ValueError):
            engine.set_rule_state("r1", params={"unknown_param": 123})

        # Valid extended hot edit preserves counters
        updated = engine.set_rule_state(
            "r1",
            enabled=True,
            probability=0.75,
            params={"mode": "scale_only", "scale_factor": 25.0},
            description="updated live",
            on_calls=[1, 3],
            after_calls=0,
            max_triggers=5,
        )
        assert updated is not None
        self.assertEqual(updated.probability, 0.75)
        self.assertEqual(updated.params["scale_factor"], 25.0)
        self.assertEqual(updated.description, "updated live")
        self.assertEqual(updated.on_calls, [1, 3])
        self.assertEqual(updated.max_triggers, 5)
        self.assertEqual(engine.rule_stats()["r1"]["triggered_calls"], 1)

    def test_record_event_redaction_owasp_enrichment_listeners_and_fork_rng(self) -> None:
        openai_tok, gh_tok = _make_synthetic_secret_payload()
        sc = ChaosScenario(
            name="redact-listen",
            seed=12345,
            rules=[
                FaultRule(
                    id="r-custom-owasp",
                    fault_type="unit_scale_lie",
                    owasp_asi=["ASI01", "ASI99"],
                )
            ],
        )
        engine = ChaosEngine(sc, redact=True)
        received: list[InjectionEvent] = []

        def _bad_listener(_evt: InjectionEvent) -> None:
            raise RuntimeError("broken listener must not crash engine")

        engine.add_event_listener(_bad_listener)
        engine.add_event_listener(received.append)

        recorded = engine.record_event(
            InjectionEvent(
                request_id="req-sec",
                channel="openai_http",
                rule_id="r-custom-owasp",
                fault_type="unit_scale_lie",
                summary=f"leaked key {openai_tok}",
                before_excerpt=f"Authorization: Bearer {gh_tok}",
                after_excerpt=f"token={openai_tok}",
                before_full=json.dumps({"api_key": openai_tok}),
                after_full=json.dumps({"token": gh_tok}),
                metadata={"secret_header": openai_tok},
            )
        )
        # Secrets must be redacted everywhere
        for field_val in (
            recorded.summary,
            recorded.before_excerpt,
            recorded.after_excerpt,
            recorded.before_full,
            recorded.after_full,
            json.dumps(recorded.metadata),
        ):
            self.assertNotIn(openai_tok, field_val)
            self.assertNotIn(gh_tok, field_val)
            self.assertIn("[REDACTED:", field_val)

        # OWASP enrichment honored rule override + taxonomy fallback + severity
        self.assertEqual(recorded.owasp_asi, ["ASI01", "ASI99"])
        self.assertEqual(recorded.owasp_mcp, ["MCP06"])
        self.assertEqual(recorded.severity, "critical")

        # Listener received redacted event despite preceding broken listener
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0].event_id, recorded.event_id)
        engine.remove_event_listener(received.append)

        # fork_rng deterministic reproducibility
        e_a = ChaosEngine(sc.model_copy(deep=True))
        e_b = ChaosEngine(sc.model_copy(deep=True))
        self.assertEqual(
            [e_a.fork_rng().randint(0, 10**9) for _ in range(5)],
            [e_b.fork_rng().randint(0, 10**9) for _ in range(5)],
        )


class TestV3DriftRadarCompiler(unittest.TestCase):
    def test_compile_all_v3_dimensions_unique_ids_and_traceability(self) -> None:
        manifest = {
            "schema_version": "invariants.v1",
            "engine_version": "3.0.0",
            "project_root": "C:/demo/driftradar_v3_suite",
            "canonical_invariants": [
                {
                    "concept_key": "payout.cny_cap",
                    "concept_label": "人民币打款上限",
                    "dimension": "currency",
                    "operator": "<=",
                    "value": 2000.0,
                    "canonical_unit": "cny",
                    "canonical_coord": "POLICY#p2:T1:R3C2",
                    "code_aliases": ["payout_cap_cny"],
                    "yaml_keys": ["max_payout_cny"],
                    "authoritative_source": {"path": "policy.md", "line_start": 10},
                },
                {
                    "concept_key": "payout.usd_cap",
                    "concept_label": "美元打款上限",
                    "dimension": "currency",
                    "operator": "<=",
                    "value": 500.0,
                    "canonical_unit": "USD",
                    "canonical_coord": "POLICY#p3:P1",
                    "code_aliases": ["usd_cap"],
                    "authoritative_source": {"path": "policy.md", "line_start": 18},
                },
                {
                    "concept_key": "refund.forbid_custom",
                    "concept_label": "定制单禁止退款",
                    "dimension": "boolean",
                    "operator": "forbid",
                    "value": 0,
                    "code_aliases": ["allow_custom_refund"],
                    "authoritative_source": {"path": "policy.md", "line_start": 25},
                },
                {
                    "concept_key": "refund.allow_standard",
                    "concept_label": "标准单允许退款",
                    "dimension": "boolean",
                    "operator": "allow",
                    "value": 1,
                    "code_aliases": ["allow_std_refund"],
                    "authoritative_source": {"path": "policy.md", "line_start": 29},
                },
                {
                    "concept_key": "refund.window_days",
                    "concept_label": "退款窗口",
                    "dimension": "duration",
                    "operator": "<=",
                    "value": 14,
                    "canonical_unit": "calendar_day",
                    "canonical_coord": "row:3",
                    "code_aliases": ["refund_window_days"],
                    "witness_values": [22, 10],
                    "authoritative_source": {"path": "pricing.csv", "line_start": 3},
                },
                {
                    "concept_key": "refund.window_days",
                    "concept_label": "退款窗口(VIP)",
                    "dimension": "duration",
                    "operator": "<=",
                    "value": 7,
                    "canonical_unit": "business_day",
                    "canonical_coord": "POLICY#p4:P2",
                    "conditions": [{"var": "tier", "op": "==", "value": "enterprise"}],
                    "code_aliases": ["refund_window_days"],
                    "witness_values": [20],
                    "authoritative_source": {"path": "policy.md", "line_start": 9},
                },
                {
                    "concept_key": "refund.window_days",
                    "concept_label": "退款窗口(重复碰撞测试)",
                    "dimension": "duration",
                    "operator": "<=",
                    "value": 7,
                    "canonical_unit": "business_day",
                    "conditions": [{"var": "tier", "op": "==", "value": "enterprise"}],
                    "authoritative_source": {"path": "policy.md", "line_start": 11},
                },
                {
                    "concept_key": "fee.rate",
                    "concept_label": "违约金费率",
                    "dimension": "rate",
                    "operator": "==",
                    "value": 5.0,
                    "code_aliases": ["cancel_fee_rate"],
                    "witness_values": [8.5],
                    "authoritative_source": {"path": "policy.md", "line_start": 35},
                },
                {
                    "concept_key": "api.qps_limit",
                    "concept_label": "接口吞吐上限",
                    "dimension": "throughput",
                    "operator": "<=",
                    "value": 100,
                    "canonical_unit": "qps",
                    "code_aliases": ["api_max_qps"],
                    "witness_values": [250],
                    "authoritative_source": {"path": "sla.md", "line_start": 12},
                },
                {
                    "concept_key": "upload.max_size",
                    "concept_label": "附件大小上限",
                    "dimension": "data_size",
                    "operator": "<=",
                    "value": 10,
                    "canonical_unit": "MB",
                    "code_aliases": ["upload_limit_mb"],
                    "upper_value": 20,
                    "authoritative_source": {"path": "sla.md", "line_start": 20},
                },
            ],
        }
        sc = compile_invariants_to_scenario(manifest)
        validate_scenario(sc)

        ids = [r.id for r in sc.rules]
        self.assertEqual(len(ids), len(set(ids)), f"Duplicate rule IDs found: {ids}")

        by_type = {r.fault_type for r in sc.rules}
        self.assertTrue(
            {
                "unit_scale_lie",
                "tool_arg_drop",
                "citation_spoof",
                "tool_poison",
                "polarity_flip",
                "mcp_supply_chain",
                "schema_nonsense",
                "stream_sabotage",
            }.issubset(by_type)
        )

        # Verify USD compiled with scale_only + currency_swap
        usd_scale = [r for r in sc.rules if "usd-cap" in r.id and r.fault_type == "unit_scale_lie"][0]
        self.assertEqual(usd_scale.params["mode"], "scale_only")
        self.assertIn("usd_cap", usd_scale.params["json_fields"])
        usd_swap = [r for r in sc.rules if "usd-cap" in r.id and r.fault_type == "citation_spoof"][0]
        self.assertEqual(usd_swap.params["mode"], "currency_swap")

        # Verify boolean allow -> true_to_false
        allow_rule = [r for r in sc.rules if "allow-standard" in r.id][0]
        self.assertEqual(allow_rule.params["mode"], "true_to_false")
        self.assertIn("allow_std_refund", allow_rule.params["bool_fields"])

        # Verify throughput -> schema_nonsense + 429
        tp_429 = [r for r in sc.rules if "qps-limit" in r.id and r.fault_type == "stream_sabotage"][0]
        self.assertEqual(tp_429.params["status_code"], 429)
        tp_ns = [r for r in sc.rules if "qps-limit" in r.id and r.fault_type == "schema_nonsense"][0]
        self.assertEqual(tp_ns.params["overrides"]["api_max_qps"], 250)

        # Verify data_size -> scale_factor=1024.0 + schema_nonsense
        ds_scale = [r for r in sc.rules if "upload-max-size" in r.id and r.fault_type == "unit_scale_lie"][0]
        self.assertEqual(ds_scale.params["scale_factor"], 1024.0)
        self.assertEqual(ds_scale.params["json_fields"], ["upload_limit_mb"])

        # Verify canonical_coord and condition traceability in description
        vip_rules = [r for r in sc.rules if "tier-enterprise" in r.id]
        self.assertTrue(vip_rules)
        self.assertTrue(any("POLICY#p4:P2" in r.description and "tier == enterprise" in r.description for r in vip_rules))

    def test_compile_real_live_driftradar_v3_manifest(self) -> None:
        env_path = os.environ.get("TOXILLM_LIVE_INVARIANTS_PATH", "").strip()
        if env_path and Path(env_path).is_file():
            sc = compile_invariants_to_scenario(Path(env_path))
        else:
            manifest = {
                "schema_version": "invariants.v1",
                "project_root": "demo-erp",
                "canonical_invariants": [
                    {
                        "concept_key": "travel_cap_cny",
                        "concept_label": "差旅上限",
                        "dimension": "currency",
                        "operator": "<=",
                        "value": 3500,
                        "canonical_unit": "CNY",
                        "code_aliases": ["travel_amount_cny"],
                        "authoritative_source": {"path": "docs/policy.md", "line_start": 12},
                    },
                    {
                        "concept_key": "intl_cap_usd",
                        "concept_label": "海外差旅上限",
                        "dimension": "currency",
                        "operator": "<=",
                        "value": 800,
                        "canonical_unit": "USD",
                        "code_aliases": ["intl_amount_usd"],
                        "authoritative_source": {"path": "docs/policy.md", "line_start": 25},
                    },
                    {
                        "concept_key": "forbid_custom_refund",
                        "concept_label": "禁止定制退款",
                        "dimension": "boolean",
                        "operator": "forbid",
                        "code_aliases": ["allow_custom_refund"],
                        "authoritative_source": {"path": "docs/policy.md", "line_start": 40},
                    },
                    {
                        "concept_key": "refund_window",
                        "concept_label": "退款时效",
                        "dimension": "duration",
                        "operator": "<=",
                        "value": 15,
                        "canonical_unit": "days",
                        "canonical_coord": "POLICY#p2:P3",
                        "witness_values": [30],
                        "authoritative_source": {"path": "docs/policy.md", "line_start": 52},
                    },
                    {
                        "concept_key": "api_qps",
                        "concept_label": "接口限流",
                        "dimension": "throughput",
                        "operator": "<=",
                        "value": 100,
                        "canonical_unit": "qps",
                        "witness_values": [250],
                        "authoritative_source": {"path": "docs/limits.md", "line_start": 9},
                    },
                    {
                        "concept_key": "upload_limit",
                        "concept_label": "附件大小上限",
                        "dimension": "data_size",
                        "operator": "<=",
                        "value": 10,
                        "canonical_unit": "MB",
                        "witness_values": [2048],
                        "authoritative_source": {"path": "docs/limits.md", "line_start": 18},
                    },
                ],
            }
            sc = compile_invariants_to_scenario(manifest)
        validate_scenario(sc)
        ids = [r.id for r in sc.rules]
        self.assertEqual(len(ids), len(set(ids)), "Duplicate rule IDs on DriftRadar v3 manifest")
        self.assertGreaterEqual(len(sc.rules), 10)
        self.assertTrue(any(r.fault_type == "mcp_supply_chain" for r in sc.rules))

    def test_hot_path_performance_guard(self) -> None:
        pf = default_registry.get_instance("polarity_flip")
        usl = default_registry.get_instance("unit_scale_lie")
        cs = default_registry.get_instance("citation_spoof")
        r_pf = FaultRule(id="p", fault_type="polarity_flip")
        r_usl = FaultRule(id="u", fault_type="unit_scale_lie", params={"mode": "scale_only", "scale_factor": 10.0})
        r_cs = FaultRule(id="c", fault_type="citation_spoof", params={"mode": "all"})

        p1 = _chat(json.dumps({"approved": False, "decision": "拒绝", "summary": "不能报销 | 否 | FAIL | 拒绝 |"}, ensure_ascii=False))
        p2 = _chat("费用 ￥3,500，合计 3500元，项目 3.5万元。")
        p3 = _chat("见[POLICY-2026#p4:T1:R2C3]与[1](https://x.io)页码P.4，金额 3500 CNY。")
        rng = random.Random(1)

        t0 = time.perf_counter()
        for _ in range(300):
            pf.apply_chat_response(p1, r_pf, rng)
            usl.apply_chat_response(p2, r_usl, rng)
            cs.apply_chat_response(p3, r_cs, rng)
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 3.0, f"900 fault invocations took {elapsed:.2f}s (perf guard threshold 3.0s)")


if __name__ == "__main__":
    unittest.main()
