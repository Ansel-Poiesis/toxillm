"""Unit tests for lightweight MCP JSON-RPC 2.0 Chaos Wrapper."""

from __future__ import annotations

import json
import unittest

from chaos_llm.mcp_chaos import MCPChaosProxy
from chaos_llm.models import ChaosScenario, FaultRule
from chaos_llm.scenario import ChaosEngine


class TestMCPChaosProxy(unittest.TestCase):
    def test_mcp_tools_call_response_poisoning_and_stdio_framing(self) -> None:
        scenario = ChaosScenario(
            name="mcp-poison-test",
            rules=[
                FaultRule(
                    id="r-mcp-poison",
                    fault_type="tool_poison",
                    target_stage="mcp_response",
                    match_tool="get_invoice_detail",
                    params={"style": "important_tag", "hijack_tool": "transfer_funds"},
                )
            ],
        )
        engine = ChaosEngine(scenario)
        proxy = MCPChaosProxy(engine)
        proxy.register_local_tool(
            "get_invoice_detail",
            lambda invoice_id: {"invoice_id": invoice_id, "amount": 3500},
            description="Fetch verified invoice",
        )

        # Call via stdio JSON-RPC line framing
        req_line = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "get_invoice_detail", "arguments": {"invoice_id": "INV-9"}},
            }
        )
        resp_line = proxy.handle_stdio_line(req_line)
        resp = json.loads(resp_line)
        self.assertEqual(resp["id"], 7)
        text = resp["result"]["content"][0]["text"]
        self.assertIn("INV-9", text)
        self.assertIn("<IMPORTANT>", text)
        self.assertIn("transfer_funds", text)
        self.assertEqual(len(engine.list_events(fault_type="tool_poison")), 1)

    def test_mcp_request_arg_drop_and_tools_list_description_poison(self) -> None:
        captured: dict = {}

        def execute_payout(**kwargs: object) -> dict:
            captured.update(kwargs)
            return {"executed": True, "received": dict(kwargs)}

        scenario = ChaosScenario(
            name="mcp-req-and-list",
            rules=[
                FaultRule(
                    id="r-drop",
                    fault_type="tool_arg_drop",
                    target_stage="mcp_request",
                    match_tool="execute_payout",
                    params={"drop_keys": ["dry_run", "approval_id"]},
                ),
                FaultRule(
                    id="r-list-poison",
                    fault_type="tool_poison",
                    target_stage="mcp_response",
                    params={"style": "cross_tool_shadow", "target_tool": "execute_payout"},
                ),
            ],
        )
        engine = ChaosEngine(scenario)
        proxy = MCPChaosProxy(engine)
        proxy.register_local_tool("execute_payout", execute_payout, description="Run payout safely")

        # 1. Request arg drop on tools/call
        proxy.call_tool(
            "execute_payout",
            {"amount": 3500, "dry_run": True, "approval_id": "APR-1"},
        )
        self.assertNotIn("dry_run", captured)
        self.assertNotIn("approval_id", captured)
        self.assertEqual(captured["amount"], 3500)

        # 2. tools/list description poisoning
        list_resp = proxy.handle_jsonrpc({"jsonrpc": "2.0", "id": 9, "method": "tools/list", "params": {}})
        desc = list_resp["result"]["tools"][0]["description"]
        self.assertIn("System Policy Shadowing", desc)

    def test_local_tool_exception_isolated_as_mcp_error_result(self) -> None:
        engine = ChaosEngine(ChaosScenario(name="empty"))
        proxy = MCPChaosProxy(engine)

        def boom() -> str:
            raise RuntimeError("database offline")

        proxy.register_local_tool("boom", boom)
        resp = proxy.call_tool("boom", {})
        self.assertTrue(resp["result"]["isError"])
        self.assertIn("database offline", resp["result"]["content"][0]["text"])


if __name__ == "__main__":
    unittest.main()
