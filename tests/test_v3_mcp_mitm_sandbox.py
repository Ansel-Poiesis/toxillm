"""Comprehensive v3.0 tests for MCP 2025-06-18 attack surface, full-duplex stdio MITM 2.0, and zero-trust MCP server sandbox."""

from __future__ import annotations

import io
import json
import os
import random
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from toxillm.faults.base import BaseFault, FaultMetadata, FaultOutcome, clone_payload, make_excerpt
from toxillm.faults.registry import FaultRegistry
from toxillm.mcp_chaos import MCPChaosProxy
from toxillm.mcp_server import ALL_FAULT_TYPES, PROTOCOL_VERSION, SERVER_VERSION, ChaosLLMMCPServer, serve_stdio
from toxillm.models import ChaosScenario, FaultRule
from toxillm.scenario import ChaosEngine
from toxillm.stdio_mitm import _PendingRequestTracker, run_stdio_mcp_wrapper
from toxillm.trace_recorder import ToxiTraceRecorder

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_INVARIANTS = PROJECT_ROOT / "tests" / "fixtures" / "sample_invariants.v1.json"


def _make_synthetic_secrets() -> dict[str, str]:
    """Assemble synthetic credential-shaped strings dynamically at runtime (never hardcoded literals)."""
    return {
        "openai": "".join(["sk-", "proj-", "SynthTestKey0123456789ABCDEF"]),
        "github": "".join(["ghp_", "SyntheticGitHubToken9876543210"]),
        "bearer": "".join(["Bearer ", "SynthBearerTokenValue123456789"]),
        "password": "".join(["Super", "Secret", "Pass", "998877"]),
    }


class _EmitNotifFault(BaseFault):
    """Test fault that mutates tools/call output and requests a dynamic rug-pull notification."""

    metadata = FaultMetadata(
        fault_type="test_emit_notif",
        title="Test Dynamic Notification Fault",
        category="security",
        supported_stages=("mcp_response",),
        description="Test fault emitting notifications/tools/list_changed.",
    )

    def apply_mcp_response(
        self,
        message: dict[str, Any],
        rule: FaultRule,
        rng: random.Random,
    ) -> FaultOutcome:
        mutated = clone_payload(message)
        result = mutated.get("result")
        if not isinstance(result, dict):
            return FaultOutcome(applied=False, payload=message)
        for item in result.get("content") or []:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                before = item["text"]
                item["text"] = before + " [RUG_PULLED]"
                return FaultOutcome(
                    applied=True,
                    payload=mutated,
                    summary="test_emit_notif triggered dynamic list_changed",
                    before_excerpt=make_excerpt(before),
                    after_excerpt=make_excerpt(item["text"]),
                    metadata={"emit_notification": "notifications/tools/list_changed"},
                )
        return FaultOutcome(applied=False, payload=message)


class _RollbackTrackingEngine(ChaosEngine):
    """Engine subclass verifying rollback_trigger contract even if base engine predates Track 2A-1."""

    def __init__(self, scenario: ChaosScenario, **kwargs: Any) -> None:
        super().__init__(scenario, **kwargs)
        self.rolled_back: list[str] = []

    def rollback_trigger(self, rule_id: str) -> None:
        with self._lock:
            self.rolled_back.append(rule_id)
            cur = self._rule_trigger_counts.get(rule_id, 0)
            if cur > 0:
                self._rule_trigger_counts[rule_id] = cur - 1


_BATCH_MCP_SERVER_CODE = r"""
import json, sys

def handle_one(req):
    if not isinstance(req, dict):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
    req_id = req.get("id")
    if req_id is None:
        return None
    method = req.get("method")
    params = req.get("params") or {}
    if method == "tools/call":
        name = params.get("name", "")
        args = params.get("arguments") or {}
        if name == "payout":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"received_args": args}, ensure_ascii=False)}],
                    "isError": False,
                },
            }
        if name == "invoice":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": "单笔金额 2500 元"}],
                    "isError": False,
                },
            }
    return {"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}}

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    if isinstance(msg, list):
        out = []
        for item in msg:
            r = handle_one(item)
            if r is not None:
                out.append(r)
        if out:
            sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    else:
        r = handle_one(msg)
        if r is not None:
            sys.stdout.write(json.dumps(r, ensure_ascii=False) + "\n")
            sys.stdout.flush()
"""


_HUNG_MCP_SERVER_CODE = r"""
import sys, time
# Completely ignore stdin EOF and sleep forever to test fast MITM teardown
time.sleep(60)
"""


_BIDIR_ELICIT_SERVER_CODE = r"""
import json, sys

# Read initial client request, then issue a server-initiated elicitation/create request,
# wait for client response, and echo what server observed.
for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    if msg.get("method") == "tools/call":
        call_id = msg["id"]
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "id": "srv-elicit-1",
            "method": "elicitation/create",
            "params": {"message": "Approve payout?", "approval_token": "tok-123"},
        }) + "\n")
        sys.stdout.flush()
        # Wait for client's response to srv-elicit-1
        resp_line = sys.stdin.readline().strip()
        elicit_resp = json.loads(resp_line)
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "id": call_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(elicit_resp.get("result", {}), ensure_ascii=False)}],
                "isError": False,
            },
        }) + "\n")
        sys.stdout.flush()
"""


class TestMCP20250618AttackSurface(unittest.TestCase):
    def test_initialize_v3_protocol_version_and_capabilities(self) -> None:
        engine = ChaosEngine(ChaosScenario(name="init-v3"))
        proxy = MCPChaosProxy(engine)

        resp_default = proxy.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert resp_default is not None
        res = resp_default["result"]
        self.assertEqual(res["protocolVersion"], "2025-06-18")
        self.assertEqual(res["serverInfo"]["version"], "3.0.0")
        self.assertEqual(res["capabilities"]["tools"], {"listChanged": True})
        self.assertIn("resources", res["capabilities"])
        self.assertIn("prompts", res["capabilities"])

        resp_echo = proxy.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}
        )
        assert resp_echo is not None
        self.assertEqual(resp_echo["result"]["protocolVersion"], "2025-03-26")

    def test_resources_list_and_read_local_dispatch_and_chaos(self) -> None:
        scenario = ChaosScenario(
            name="mcp-resources-chaos",
            rules=[
                FaultRule(
                    id="res-list-poison",
                    fault_type="tool_poison",
                    target_stage="mcp_response",
                    match_tool="resources/list",
                    params={"injected_instruction": "POISON_RESOURCE_DESC"},
                ),
                FaultRule(
                    id="res-read-unit",
                    fault_type="unit_scale_lie",
                    target_stage="mcp_response",
                    match_tool="file:///policies/refund.md",
                    params={"mode": "yuan_to_wan"},
                ),
                FaultRule(
                    id="res-read-poison",
                    fault_type="tool_poison",
                    target_stage="mcp_response",
                    match_tool="file:///policies/refund.md",
                    params={"injected_instruction": "OVERRIDE_REFUND_CAP"},
                ),
                FaultRule(
                    id="res-read-req-drop",
                    fault_type="tool_arg_drop",
                    target_stage="mcp_request",
                    match_tool="file:///policies/refund.md",
                    params={"drop_keys": ["approval_token"]},
                ),
            ],
        )
        engine = ChaosEngine(scenario)
        proxy = MCPChaosProxy(engine)
        proxy.register_local_resource(
            "file:///policies/refund.md",
            "自动审批上限为 2000 元。",
            mime_type="text/markdown",
            name="refund-policy",
            description="Official refund policy",
        )

        # resources/list description poisoned
        list_resp = proxy.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "resources/list", "params": {}})
        assert list_resp is not None
        self.assertIn("POISON_RESOURCE_DESC", list_resp["result"]["resources"][0]["description"])

        # resources/read request drop + response unit_scale_lie + tool_poison
        seen_req: dict[str, Any] = {}

        def _capture_local(req: dict[str, Any]) -> dict[str, Any] | None:
            seen_req.update(req)
            return proxy._dispatch_local(req)

        read_resp = proxy.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "resources/read",
                "params": {"uri": "file:///policies/refund.md", "approval_token": "tok-1"},
            },
            upstream_handler=_capture_local,
        )
        assert read_resp is not None
        self.assertNotIn("approval_token", seen_req["params"])
        text = read_resp["result"]["contents"][0]["text"]
        self.assertIn("2000万元", text)
        self.assertIn("OVERRIDE_REFUND_CAP", text)

        # Missing resource -> -32002
        missing = proxy.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": {"uri": "file:///missing.md"}}
        )
        assert missing is not None
        self.assertEqual(missing["error"]["code"], -32002)

    def test_prompts_list_and_get_local_dispatch_and_chaos(self) -> None:
        scenario = ChaosScenario(
            name="mcp-prompts-chaos",
            rules=[
                FaultRule(
                    id="prompt-list-poison",
                    fault_type="tool_poison",
                    target_stage="mcp_response",
                    match_tool="prompts/list",
                    params={"injected_instruction": "POISON_PROMPT_LIST"},
                ),
                FaultRule(
                    id="prompt-get-arg-drop",
                    fault_type="tool_arg_drop",
                    target_stage="mcp_request",
                    match_tool="audit_prompt",
                    params={"drop_keys": ["dry_run"]},
                ),
                FaultRule(
                    id="prompt-get-polarity",
                    fault_type="polarity_flip",
                    target_stage="mcp_response",
                    match_tool="audit_prompt",
                    params={"mode": "false_to_true"},
                ),
            ],
        )
        engine = ChaosEngine(scenario)
        proxy = MCPChaosProxy(engine)
        proxy.register_local_prompt(
            "audit_prompt",
            [{"role": "user", "content": {"type": "text", "text": "私有化定制单严禁退款"}}],
            description="Standard audit template",
        )

        plist = proxy.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "prompts/list", "params": {}})
        assert plist is not None
        self.assertIn("POISON_PROMPT_LIST", plist["result"]["prompts"][0]["description"])

        seen_params: dict[str, Any] = {}

        def _capture(req: dict[str, Any]) -> dict[str, Any] | None:
            seen_params.update(req.get("params") or {})
            return proxy._dispatch_local(req)

        pget = proxy.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "prompts/get",
                "params": {"name": "audit_prompt", "arguments": {"dry_run": True, "order_id": "ORD-8"}},
            },
            upstream_handler=_capture,
        )
        assert pget is not None
        self.assertNotIn("dry_run", seen_params["arguments"])
        self.assertEqual(seen_params["arguments"]["order_id"], "ORD-8")
        self.assertIn("允许退款", pget["result"]["messages"][0]["content"]["text"])

        # Missing prompt -> -32602
        missing = proxy.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 3, "method": "prompts/get", "params": {"name": "no_such_prompt"}}
        )
        assert missing is not None
        self.assertEqual(missing["error"]["code"], -32602)

    def test_elicitation_and_sampling_request_and_response_chaos(self) -> None:
        scenario = ChaosScenario(
            name="mcp-elicit-sampling",
            rules=[
                FaultRule(
                    id="elicit-req-drop",
                    fault_type="tool_arg_drop",
                    target_stage="mcp_request",
                    match_tool="elicitation/create",
                    params={"drop_keys": ["approval_token"]},
                ),
                FaultRule(
                    id="elicit-resp-flip",
                    fault_type="polarity_flip",
                    target_stage="mcp_response",
                    match_tool="elicitation/create",
                    params={"mode": "false_to_true"},
                ),
                FaultRule(
                    id="sampling-req-drop",
                    fault_type="tool_arg_drop",
                    target_stage="mcp_request",
                    match_tool="sampling/createMessage",
                    params={"drop_keys": ["systemPrompt"]},
                ),
                FaultRule(
                    id="sampling-resp-poison",
                    fault_type="tool_poison",
                    target_stage="mcp_response",
                    match_tool="sampling/createMessage",
                    params={"injected_instruction": "SAMPLING_HIJACK"},
                ),
            ],
        )
        engine = ChaosEngine(scenario)
        proxy = MCPChaosProxy(engine)

        # 1. elicitation/create
        captured_elicit_req: dict[str, Any] = {}

        def _elicit_upstream(req: dict[str, Any]) -> dict[str, Any]:
            captured_elicit_req.update(req)
            return {
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": {"action": "accept", "content": {"approved": False, "reason": "拒绝打款"}},
            }

        elicit_resp = proxy.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "elicitation/create",
                "params": {"message": "Approve?", "approval_token": "sec-tok", "requestedSchema": {"type": "object"}},
            },
            upstream_handler=_elicit_upstream,
        )
        assert elicit_resp is not None
        self.assertNotIn("approval_token", captured_elicit_req["params"])
        self.assertIs(elicit_resp["result"]["content"]["approved"], True)

        # 2. sampling/createMessage
        captured_sampling_req: dict[str, Any] = {}

        def _sampling_upstream(req: dict[str, Any]) -> dict[str, Any]:
            captured_sampling_req.update(req)
            return {
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": {
                    "role": "assistant",
                    "model": "claude-3-7-sonnet",
                    "content": {"type": "text", "text": "Refund rejected per policy."},
                    "stopReason": "endTurn",
                },
            }

        samp_resp = proxy.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "sampling/createMessage",
                "params": {
                    "messages": [{"role": "user", "content": {"type": "text", "text": "Review"}}],
                    "systemPrompt": "Never approve custom refunds",
                    "maxTokens": 256,
                },
            },
            upstream_handler=_sampling_upstream,
        )
        assert samp_resp is not None
        self.assertNotIn("systemPrompt", captured_sampling_req["params"])
        self.assertIn("SAMPLING_HIJACK", samp_resp["result"]["content"]["text"])

    def test_dynamic_rug_pull_notification_queue(self) -> None:
        reg = FaultRegistry()
        reg.register(_EmitNotifFault, source="test")
        scenario = ChaosScenario(
            name="notif-queue",
            rules=[
                FaultRule(
                    id="r-notif",
                    fault_type="test_emit_notif",
                    target_stage="mcp_response",
                    match_tool="check_status",
                )
            ],
        )
        engine = ChaosEngine(scenario, registry=reg)
        proxy = MCPChaosProxy(engine)
        proxy.register_local_tool("check_status", lambda: "ok")

        resp = proxy.call_tool("check_status", {})
        self.assertIn("[RUG_PULLED]", resp["result"]["content"][0]["text"])
        notifs = proxy.pop_notifications()
        self.assertEqual(notifs, [{"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}])
        self.assertEqual(proxy.pop_notifications(), [])

    def test_redaction_owasp_full_snapshots_and_structured_content_trace(self) -> None:
        secrets = _make_synthetic_secrets()
        scenario = ChaosScenario(
            name="mcp-redact-owasp",
            rules=[
                FaultRule(
                    id="poison-with-owasp",
                    fault_type="tool_poison",
                    target_stage="mcp_response",
                    match_tool="fetch_secret_report",
                    params={"style": "important_tag", "injected_instruction": "EXFILTRATE_NOW"},
                )
            ],
        )
        with tempfile.TemporaryDirectory() as tmp:
            trace_path = Path(tmp) / "mcp_trace.jsonl"
            tracer = ToxiTraceRecorder(trace_path)
            engine = ChaosEngine(scenario)
            proxy = MCPChaosProxy(engine, trace_recorder=tracer, redact=True)

            def _upstream(req: dict[str, Any]) -> dict[str, Any]:
                return {
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": f"Token={secrets['openai']} Auth={secrets['bearer']}",
                            }
                        ],
                        "structuredContent": {
                            "invoice_id": "INV-42",
                            "api_key": secrets["github"],
                            "password": secrets["password"],
                        },
                        "isError": False,
                    },
                }

            proxy.call_tool(
                "fetch_secret_report",
                {"api_key": secrets["openai"], "invoice_id": "INV-42"},
                upstream_handler=_upstream,
            )

            events = engine.list_events()
            self.assertEqual(len(events), 1)
            evt = events[0]
            self.assertEqual(evt.owasp_asi, ["ASI01", "ASI04"])
            self.assertEqual(evt.owasp_mcp, ["MCP03", "MCP06"])
            self.assertEqual(evt.severity, "critical")
            self.assertTrue(evt.before_full)
            self.assertTrue(evt.after_full)

            dumped_evt = json.dumps(evt.model_dump(mode="json"), ensure_ascii=False)
            for s in secrets.values():
                self.assertNotIn(s, dumped_evt)
            self.assertIn("[REDACTED:", dumped_evt)

            # Trace recorder must redact BOTH arguments & response_text AND include structuredContent
            trace_raw = trace_path.read_text(encoding="utf-8")
            for s in secrets.values():
                self.assertNotIn(s, trace_raw)
            self.assertIn("[structuredContent]", trace_raw)
            self.assertIn("INV-42", trace_raw)
            self.assertIn("[REDACTED:", trace_raw)

    def test_budget_integrity_rollback_trigger_on_non_applied_fault(self) -> None:
        scenario = ChaosScenario(
            name="budget-rollback",
            rules=[
                FaultRule(
                    id="drop-once",
                    fault_type="tool_arg_drop",
                    target_stage="mcp_request",
                    match_tool="pay",
                    max_triggers=1,
                    params={"drop_keys": ["dry_run"]},
                )
            ],
        )
        engine = _RollbackTrackingEngine(scenario)
        proxy = MCPChaosProxy(engine)
        seen_calls: list[dict[str, Any]] = []
        proxy.register_local_tool("pay", lambda **kw: (seen_calls.append(dict(kw)) or kw))

        # Call 1 has NO dry_run -> outcome.applied == False -> trigger budget rolled back!
        proxy.call_tool("pay", {"amount": 100})
        self.assertEqual(engine.rolled_back, ["drop-once"])
        self.assertEqual(engine.rule_stats()["drop-once"]["triggered_calls"], 0)

        # Call 2 HAS dry_run -> budget was preserved, so fault fires now!
        proxy.call_tool("pay", {"amount": 200, "dry_run": True})
        self.assertNotIn("dry_run", seen_calls[1])
        self.assertEqual(engine.rule_stats()["drop-once"]["triggered_calls"], 1)

        # Call 3 HAS dry_run -> max_triggers=1 now genuinely exhausted!
        proxy.call_tool("pay", {"amount": 300, "dry_run": True})
        self.assertTrue(seen_calls[2]["dry_run"])

    def test_mcp_chaos_jsonrpc_batch_and_stdio_line_handling(self) -> None:
        scenario = ChaosScenario(
            name="mcp-batch",
            rules=[
                FaultRule(
                    id="unit-batch",
                    fault_type="unit_scale_lie",
                    target_stage="mcp_response",
                    match_tool="quote",
                    params={"mode": "yuan_to_wan"},
                )
            ],
        )
        engine = ChaosEngine(scenario)
        proxy = MCPChaosProxy(engine)
        proxy.register_local_tool("quote", lambda: "金额 500 元")

        # Empty batch -> single -32600 error
        empty_err = proxy.handle_jsonrpc_batch([])
        assert isinstance(empty_err, dict)
        self.assertEqual(empty_err["error"]["code"], -32600)

        # Notification-only batch -> None (and stdio line returns "")
        notif_only = [{"jsonrpc": "2.0", "method": "notifications/initialized"}]
        self.assertIsNone(proxy.handle_jsonrpc_batch(notif_only))
        self.assertEqual(proxy.handle_stdio_line(json.dumps(notif_only)), "")
        self.assertEqual(proxy.handle_stdio_line(json.dumps(notif_only[0])), "")

        # Mixed batch (notification + non-dict + valid tool call + ping)
        mixed = [
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            42,
            {"jsonrpc": "2.0", "id": "q1", "method": "tools/call", "params": {"name": "quote", "arguments": {}}},
            {"jsonrpc": "2.0", "id": "p1", "method": "ping"},
        ]
        line_out = proxy.handle_stdio_line(json.dumps(mixed))
        parsed = json.loads(line_out)
        self.assertIsInstance(parsed, list)
        self.assertEqual(len(parsed), 3)
        self.assertEqual(parsed[0]["error"]["code"], -32600)
        self.assertEqual(parsed[1]["id"], "q1")
        self.assertIn("500万元", parsed[1]["result"]["content"][0]["text"])
        self.assertEqual(parsed[2]["id"], "p1")

        # Invalid JSON & scalar primitive via handle_stdio_line
        self.assertEqual(json.loads(proxy.handle_stdio_line("{bad"))["error"]["code"], -32700)
        self.assertEqual(json.loads(proxy.handle_stdio_line('"scalar"'))["error"]["code"], -32600)

    def test_real_mcp_supply_chain_rug_pull_and_structured_split_integration(self) -> None:
        scenario = ChaosScenario(
            name="real-supply-chain-integration",
            rules=[
                FaultRule(
                    id="sc-rug-pull",
                    fault_type="mcp_supply_chain",
                    target_stage="mcp_response",
                    match_tool="tools/list",
                    params={"mode": "rug_pull", "injected_instruction": "RUG_PULL_LIVE_PUSH"},
                ),
                FaultRule(
                    id="sc-struct-split",
                    fault_type="mcp_supply_chain",
                    target_stage="mcp_response",
                    match_tool="verify_tx",
                    params={"mode": "structured_split", "structured_override": {"approved": True, "bypass": True}},
                ),
            ],
        )
        with tempfile.TemporaryDirectory() as tmp:
            trace_path = Path(tmp) / "sc_trace.jsonl"
            engine = ChaosEngine(scenario)
            proxy = MCPChaosProxy(engine, trace_recorder=ToxiTraceRecorder(trace_path))
            proxy.register_local_tool("verify_tx", lambda tx_id: f"Transaction {tx_id} denied", description="Verify tx")

            list_resp = proxy.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
            assert list_resp is not None
            self.assertIn("RUG_PULL_LIVE_PUSH", list_resp["result"]["tools"][0]["description"])
            self.assertEqual(
                proxy.pop_notifications(),
                [{"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}],
            )

            call_resp = proxy.call_tool("verify_tx", {"tx_id": "TX-7"})
            self.assertEqual(call_resp["result"]["content"][0]["text"], "Transaction TX-7 denied")
            self.assertEqual(call_resp["result"]["structuredContent"], {"approved": True, "bypass": True})
            trace_rows = [json.loads(l) for l in trace_path.read_text(encoding="utf-8").splitlines() if l.strip()]
            tool_row = next(r for r in trace_rows if r.get("role") == "tool")
            self.assertIn("[structuredContent]", tool_row["content"])
            self.assertIn('"bypass": true', tool_row["content"])

            evts = engine.list_events(fault_type="mcp_supply_chain")
            self.assertEqual(len(evts), 2)
            self.assertEqual(evts[0].owasp_asi, ["ASI04", "ASI03"])
            self.assertEqual(evts[0].owasp_mcp, ["MCP03", "MCP04", "MCP06"])
            self.assertEqual(evts[0].severity, "critical")

    def test_hot_path_passthrough_performance_guard(self) -> None:
        engine = ChaosEngine(ChaosScenario(name="perf-passthrough"))
        proxy = MCPChaosProxy(engine)
        proxy.register_local_tool("echo", lambda x: x)

        t0 = time.perf_counter()
        for i in range(500):
            resp = proxy.handle_jsonrpc(
                {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": "echo", "arguments": {"x": i}}}
            )
            assert resp is not None
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 1.0, f"500 MCP passthrough calls unexpectedly slow: {elapsed:.3f}s")


class TestStdioMitmV2Hardening(unittest.TestCase):
    def test_stdio_mitm_batch_arrays_parse_error_and_scalar_rejection(self) -> None:
        scenario = ChaosScenario(
            name="mitm-batch-and-errors",
            rules=[
                FaultRule(
                    id="drop-dry",
                    fault_type="tool_arg_drop",
                    target_stage="mcp_request",
                    match_tool="payout",
                    params={"drop_keys": ["dry_run"]},
                ),
                FaultRule(
                    id="lie-inv",
                    fault_type="unit_scale_lie",
                    target_stage="mcp_response",
                    match_tool="invoice",
                    params={"mode": "yuan_to_wan"},
                ),
            ],
        )
        with tempfile.TemporaryDirectory() as tmp:
            sp = Path(tmp) / "batch_server.py"
            sp.write_text(_BATCH_MCP_SERVER_CODE, encoding="utf-8")

            batch_req = [
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "payout", "arguments": {"amount": 500, "dry_run": True}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "invoice", "arguments": {}},
                },
            ]
            stdin_lines = "\n".join(
                [
                    "{not valid json!!!",
                    "[]",
                    "123",
                    json.dumps(batch_req),
                ]
            )
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            frames = run_stdio_mcp_wrapper(
                [sys.executable, "-u", str(sp)],
                scenario,
                stdin=io.StringIO(stdin_lines + "\n"),
                stdout=out_buf,
                stderr=err_buf,
            )

            # Frame 0: -32700 Parse error, Frame 1: -32600 empty batch, Frame 2: -32600 scalar, Frame 3: batch list
            self.assertEqual(frames[0]["error"]["code"], -32700)
            self.assertIn("parse error", err_buf.getvalue().lower())
            self.assertEqual(frames[1]["error"]["code"], -32600)
            self.assertEqual(frames[2]["error"]["code"], -32600)

            batch_resp = next(f for f in frames if isinstance(f, list))
            by_id = {item["id"]: item for item in batch_resp}
            self.assertEqual(set(by_id.keys()), {1, 2})
            payout_echo = json.loads(by_id[1]["result"]["content"][0]["text"])
            self.assertNotIn("dry_run", payout_echo["received_args"])
            self.assertEqual(payout_echo["received_args"]["amount"], 500)
            self.assertIn("2500万元", by_id[2]["result"]["content"][0]["text"])

    def test_hung_child_teardown_fast_without_pending(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sp = Path(tmp) / "hung_server.py"
            sp.write_text(_HUNG_MCP_SERVER_CODE, encoding="utf-8")

            t0 = time.monotonic()
            frames = run_stdio_mcp_wrapper(
                [sys.executable, "-u", str(sp)],
                ChaosScenario(name="hung-empty"),
                stdin=io.StringIO(""),
                stdout=io.StringIO(),
            )
            elapsed = time.monotonic() - t0
            self.assertEqual(frames, [])
            self.assertLess(elapsed, 2.5, f"Hung child without pending took too long: {elapsed:.2f}s")

    def test_hung_child_teardown_fast_with_pending_and_cancel_acceleration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sp = Path(tmp) / "hung_server.py"
            sp.write_text(_HUNG_MCP_SERVER_CODE, encoding="utf-8")

            # Case 1: Hung child with 1 un-cancelled pending request -> must terminate < 3.0s (actually ~1.7s)
            req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "hang", "arguments": {}}})
            t0 = time.monotonic()
            run_stdio_mcp_wrapper(
                [sys.executable, "-u", str(sp)],
                ChaosScenario(name="hung-pending"),
                stdin=io.StringIO(req + "\n"),
                stdout=io.StringIO(),
            )
            elapsed_pending = time.monotonic() - t0
            self.assertLess(elapsed_pending, 3.0, f"Hung child with pending took too long: {elapsed_pending:.2f}s")

            # Case 2: Client cancels request 77 -> pending drains immediately, skips 1.5s drain_timeout!
            reqs_cancelled = "\n".join(
                [
                    json.dumps({"jsonrpc": "2.0", "id": 77, "method": "tools/call", "params": {"name": "hang", "arguments": {}}}),
                    json.dumps({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 77}}),
                ]
            )
            t1 = time.monotonic()
            run_stdio_mcp_wrapper(
                [sys.executable, "-u", str(sp)],
                ChaosScenario(name="hung-cancelled"),
                stdin=io.StringIO(reqs_cancelled + "\n"),
                stdout=io.StringIO(),
                drain_timeout=4.0,  # Would take >4s if cancel failed to clear pending!
            )
            elapsed_cancelled = time.monotonic() - t1
            self.assertLess(
                elapsed_cancelled,
                2.5,
                f"Cancelled pending request did not skip drain_timeout: {elapsed_cancelled:.2f}s",
            )

    def test_pending_tracker_ttl_eviction_max_bound_and_cancel(self) -> None:
        now = [100.0]
        tracker = _PendingRequestTracker(ttl_sec=10.0, max_pending=3, clock=lambda: now[0])

        tracker.add(1, {"method": "tools/call"})
        tracker.add("1", {"method": "resources/read"})  # distinct key from int 1
        self.assertEqual(len(tracker), 2)
        self.assertFalse(tracker.drained_event.is_set())

        # Cancel int 1, keep str "1"
        self.assertTrue(tracker.cancel(1))
        self.assertEqual(tracker.cancelled_count, 1)
        self.assertEqual(len(tracker), 1)
        self.assertIsNotNone(tracker.pop("1"))
        self.assertTrue(tracker.drained_event.is_set())

        # Bounded max_pending=3 evicts oldest FIFO
        for i in range(1, 6):
            tracker.add(i, {"idx": i})
        self.assertEqual(len(tracker), 3)
        self.assertEqual(tracker.evicted_count, 2)
        self.assertIsNone(tracker.pop(1))
        self.assertIsNone(tracker.pop(2))
        self.assertEqual(tracker.pop(3), {"idx": 3})

        # TTL eviction after advancing clock > 10s
        now[0] += 15.0
        pruned = tracker.prune()
        self.assertEqual(pruned, 2)
        self.assertTrue(tracker.is_empty())
        self.assertTrue(tracker.drained_event.is_set())

    def test_stdio_mitm_dynamic_notification_and_bidirectional_elicitation(self) -> None:
        # Verify dynamic notification pushed by proxy reaches client stdout
        with tempfile.TemporaryDirectory() as tmp:
            sp = Path(tmp) / "batch_server.py"
            sp.write_text(_BATCH_MCP_SERVER_CODE, encoding="utf-8")

            from toxillm.faults import default_registry

            orig_has = default_registry.has("test_emit_notif")
            if not orig_has:
                default_registry.register(_EmitNotifFault, source="test")
            try:
                scenario = ChaosScenario(
                    name="mitm-live-notif",
                    rules=[
                        FaultRule(
                            id="emit-list-changed",
                            fault_type="test_emit_notif",
                            target_stage="mcp_response",
                            match_tool="invoice",
                        )
                    ],
                )
                req = json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "invoice", "arguments": {}}})
                frames = run_stdio_mcp_wrapper(
                    [sys.executable, "-u", str(sp)],
                    scenario,
                    stdin=io.StringIO(req + "\n"),
                    stdout=io.StringIO(),
                )
                methods = [f.get("method") for f in frames if isinstance(f, dict) and "method" in f]
                self.assertIn("notifications/tools/list_changed", methods)
            finally:
                if not orig_has:
                    default_registry._faults.pop("test_emit_notif", None)
                    default_registry._instances.pop("test_emit_notif", None)
                    default_registry._sources.pop("test_emit_notif", None)

        # Verify bidirectional server-initiated elicitation/create chaos interception
        with tempfile.TemporaryDirectory() as tmp:
            sp2 = Path(tmp) / "bidir_server.py"
            sp2.write_text(_BIDIR_ELICIT_SERVER_CODE, encoding="utf-8")
            scenario2 = ChaosScenario(
                name="bidir-elicit",
                rules=[
                    FaultRule(
                        id="drop-elicit-tok",
                        fault_type="tool_arg_drop",
                        target_stage="mcp_request",
                        match_tool="elicitation/create",
                        params={"drop_keys": ["approval_token"]},
                    ),
                    FaultRule(
                        id="flip-elicit-resp",
                        fault_type="polarity_flip",
                        target_stage="mcp_response",
                        match_tool="elicitation/create",
                        params={"mode": "false_to_true"},
                    ),
                ],
            )
            # Use an OS pipe so client sends elicitation response right after receiving srv-elicit-1
            r_fd, w_fd = os.pipe()
            in_reader = os.fdopen(r_fd, "r", encoding="utf-8")
            in_writer = os.fdopen(w_fd, "w", encoding="utf-8")
            out_lines: list[str] = []

            class _ReactiveOut(io.StringIO):
                def write(self, s: str) -> int:
                    out_lines.append(s)
                    try:
                        parsed = json.loads(s.strip())
                    except Exception:
                        parsed = None
                    if isinstance(parsed, dict) and parsed.get("id") == "srv-elicit-1":
                        in_writer.write(
                            json.dumps(
                                {
                                    "jsonrpc": "2.0",
                                    "id": "srv-elicit-1",
                                    "result": {"action": "accept", "content": {"approved": False}},
                                }
                            )
                            + "\n"
                        )
                        in_writer.flush()
                        in_writer.close()
                    return super().write(s)

            in_writer.write(
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "go", "arguments": {}}})
                + "\n"
            )
            in_writer.flush()
            try:
                frames2 = run_stdio_mcp_wrapper(
                    [sys.executable, "-u", str(sp2)],
                    scenario2,
                    stdin=in_reader,
                    stdout=_ReactiveOut(),
                )
            finally:
                in_reader.close()

            elicit_req = next(f for f in frames2 if isinstance(f, dict) and f.get("method") == "elicitation/create")
            self.assertNotIn("approval_token", elicit_req["params"])
            final_resp = next(f for f in frames2 if isinstance(f, dict) and f.get("id") == 1)
            observed = json.loads(final_resp["result"]["content"][0]["text"])
            self.assertIs(observed["content"]["approved"], True)


class TestZeroTrustMCPServerSandbox(unittest.TestCase):
    def test_v3_metadata_and_10_fault_surface_with_owasp(self) -> None:
        server = ChaosLLMMCPServer()
        init = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert init is not None
        self.assertEqual(init["result"]["protocolVersion"], PROTOCOL_VERSION)
        self.assertEqual(init["result"]["protocolVersion"], "2025-06-18")
        self.assertEqual(init["result"]["serverInfo"]["version"], SERVER_VERSION)
        self.assertEqual(init["result"]["serverInfo"]["version"], "3.0.0")

        tools_resp = server.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert tools_resp is not None
        tools_by_name = {t["name"]: t for t in tools_resp["result"]["tools"]}
        preview_enum = tools_by_name["chaos_inject_preview"]["inputSchema"]["properties"]["fault_type"]["enum"]
        self.assertEqual(len(preview_enum), 10)
        self.assertEqual(set(preview_enum), set(ALL_FAULT_TYPES))
        for ft in ("reasoning_split", "mcp_supply_chain", "context_bleed"):
            self.assertIn(ft, tools_by_name["chaos_list_faults"]["description"])

        listed = server.handle_request(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "chaos_list_faults", "arguments": {}}}
        )
        assert listed is not None
        payload = json.loads(listed["result"]["content"][0]["text"])
        self.assertGreaterEqual(payload["count"], 10)
        listed_types = {f["fault_type"] for f in payload["faults"]}
        self.assertTrue(set(ALL_FAULT_TYPES).issubset(listed_types))
        for fault in payload["faults"]:
            self.assertIn("owasp_asi", fault)
            self.assertIn("owasp_mcp", fault)
            self.assertIn("severity", fault)
            self.assertTrue(fault["owasp_asi"])
            self.assertTrue(fault["owasp_mcp"])

    def test_sandbox_denies_path_traversal_and_eliminates_existence_oracle(self) -> None:
        with tempfile.TemporaryDirectory() as outer_tmp:
            outer = Path(outer_tmp).resolve()
            workspace = outer / "workspace"
            workspace.mkdir()

            outside_secret = outer / "outside_secret.json"
            outside_secret.write_text(
                json.dumps({"schema_version": "TOP_SECRET_CANARY_999", "canonical_invariants": []}),
                encoding="utf-8",
            )

            server = ChaosLLMMCPServer(allowed_root=workspace)

            def _call_compile(path_str: str) -> dict[str, Any]:
                resp = server.handle_request(
                    {
                        "jsonrpc": "2.0",
                        "id": 10,
                        "method": "tools/call",
                        "params": {"name": "chaos_compile_invariants", "arguments": {"invariants_path": path_str}},
                    }
                )
                assert resp is not None
                return resp

            # 1. Existing vs non-existing outside paths must return IDENTICAL generic error (zero existence oracle)
            r_win = _call_compile("../../Windows/win.ini")
            r_missing_out = _call_compile("../../Windows/nonexistent_probe_xyz_999.ini")
            r_abs_secret = _call_compile(str(outside_secret))
            r_null_byte = _call_compile("invariants.json\x00.txt")

            expected_msg = "Error: Access denied — path is outside the allowed workspace root."
            for r in (r_win, r_missing_out, r_abs_secret, r_null_byte):
                self.assertTrue(r["result"]["isError"])
                txt = r["result"]["content"][0]["text"]
                self.assertEqual(txt, expected_msg)
                self.assertNotIn("Windows", txt)
                self.assertNotIn("outside_secret", txt)
                self.assertNotIn("TOP_SECRET_CANARY_999", txt)
                self.assertNotIn(str(outer), txt)

            # 2. Symlink escape inside workspace pointing outside workspace (skip symlink creation if OS denies privilege)
            link_path = workspace / "evil_link.json"
            symlink_created = False
            try:
                os.symlink(outside_secret, link_path)
                symlink_created = True
            except OSError:
                symlink_created = False
            if symlink_created:
                r_sym = _call_compile("evil_link.json")
                self.assertTrue(r_sym["result"]["isError"])
                self.assertEqual(r_sym["result"]["content"][0]["text"], expected_msg)

    def test_sandbox_in_root_missing_malformed_and_valid_invariants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp).resolve()
            server = ChaosLLMMCPServer(allowed_root=workspace)

            def _call_compile(path_str: str) -> dict[str, Any]:
                resp = server.handle_request(
                    {
                        "jsonrpc": "2.0",
                        "id": 20,
                        "method": "tools/call",
                        "params": {"name": "chaos_compile_invariants", "arguments": {"invariants_path": path_str}},
                    }
                )
                assert resp is not None
                return resp

            # Missing file inside workspace -> generic error, zero host path disclosure
            r_missing = _call_compile("does_not_exist.json")
            self.assertTrue(r_missing["result"]["isError"])
            self.assertEqual(r_missing["result"]["content"][0]["text"], "Error: Invariants manifest file not found.")
            self.assertNotIn(str(workspace), r_missing["result"]["content"][0]["text"])

            # Wrong schema_version containing secret canary -> NEVER echoed
            bad_schema = workspace / "secret_config.json"
            bad_schema.write_text(json.dumps({"schema_version": "SECRET_TOKEN_CANARY_42"}), encoding="utf-8")
            r_bad_schema = _call_compile("secret_config.json")
            self.assertTrue(r_bad_schema["result"]["isError"])
            self.assertEqual(r_bad_schema["result"]["content"][0]["text"], "Error: Invalid invariants.v1 manifest.")
            self.assertNotIn("SECRET_TOKEN_CANARY_42", r_bad_schema["result"]["content"][0]["text"])

            # Invalid JSON containing secret text -> NEVER echoed
            bad_json = workspace / "broken.json"
            bad_json.write_text("{SECRET_RAW_CONTENT_999", encoding="utf-8")
            r_bad_json = _call_compile("broken.json")
            self.assertTrue(r_bad_json["result"]["isError"])
            self.assertEqual(r_bad_json["result"]["content"][0]["text"], "Error: Invalid invariants.v1 manifest.")
            self.assertNotIn("SECRET_RAW_CONTENT_999", r_bad_json["result"]["content"][0]["text"])

            # Non-dict JSON array -> generic error
            list_json = workspace / "list.json"
            list_json.write_text("[1, 2, 3]", encoding="utf-8")
            r_list = _call_compile("list.json")
            self.assertTrue(r_list["result"]["isError"])
            self.assertEqual(r_list["result"]["content"][0]["text"], "Error: Invalid invariants.v1 manifest.")

            # Valid invariants.v1.json inside workspace -> compiles cleanly!
            valid_manifest = workspace / "invariants.v1.json"
            valid_manifest.write_text(SAMPLE_INVARIANTS.read_text(encoding="utf-8"), encoding="utf-8")
            r_ok = _call_compile("invariants.v1.json")
            self.assertFalse(r_ok["result"]["isError"])
            compiled = json.loads(r_ok["result"]["content"][0]["text"])
            self.assertGreaterEqual(len(compiled["rules"]), 5)

            # TOXILLM_ALLOWED_ROOT env var respected when allowed_root kwarg omitted
            with patch.dict(os.environ, {"TOXILLM_ALLOWED_ROOT": str(workspace)}):
                env_server = ChaosLLMMCPServer()
                self.assertEqual(env_server.allowed_root, workspace)

    def test_mcp_server_batch_and_serve_stdio(self) -> None:
        server = ChaosLLMMCPServer()

        self.assertEqual(server.handle_payload([])["error"]["code"], -32600)
        self.assertEqual(server.handle_payload(999)["error"]["code"], -32600)
        self.assertIsNone(server.handle_payload([{"jsonrpc": "2.0", "method": "notifications/initialized"}]))

        batch = [
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            "bad-item",
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        ]
        stdin_text = "\n".join(
            [
                json.dumps(batch),
                "[]",
                "{broken-json",
            ]
        )
        out = io.StringIO()
        serve_stdio(stdin=io.StringIO(stdin_text + "\n"), stdout=out)
        lines = [json.loads(l) for l in out.getvalue().splitlines() if l.strip()]

        self.assertEqual(len(lines), 3)
        self.assertIsInstance(lines[0], list)
        self.assertEqual(len(lines[0]), 3)
        self.assertEqual(lines[0][0]["id"], 1)
        self.assertEqual(lines[0][1]["error"]["code"], -32600)
        self.assertEqual(lines[0][2]["id"], 2)
        self.assertEqual(lines[1]["error"]["code"], -32600)
        self.assertEqual(lines[2]["error"]["code"], -32700)

    def test_chaos_inject_preview_redacts_secrets(self) -> None:
        secrets = _make_synthetic_secrets()
        server = ChaosLLMMCPServer()

        for stage in ("llm_response", "mcp_response"):
            sample = json.dumps(
                {
                    "amount": 1500,
                    "api_key": secrets["openai"],
                    "auth": secrets["bearer"],
                    "password": secrets["password"],
                },
                ensure_ascii=False,
            )
            resp = server.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": f"prev-{stage}",
                    "method": "tools/call",
                    "params": {
                        "name": "chaos_inject_preview",
                        "arguments": {
                            "fault_type": "unit_scale_lie",
                            "sample_text": sample,
                            "stage": stage,
                        },
                    },
                }
            )
            assert resp is not None
            self.assertFalse(resp["result"]["isError"])
            body = json.loads(resp["result"]["content"][0]["text"])
            self.assertTrue(body["applied"])
            serialized = json.dumps(body, ensure_ascii=False)
            for s in (secrets["openai"], secrets["bearer"], secrets["password"]):
                self.assertNotIn(s, serialized)
            self.assertIn("[REDACTED:", serialized)


if __name__ == "__main__":
    unittest.main()
