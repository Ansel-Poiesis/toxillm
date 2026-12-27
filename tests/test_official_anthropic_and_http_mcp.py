"""Official Anthropic Python SDK & Official MCP Streamable HTTP SDK black-box E2E tests."""

from __future__ import annotations

import asyncio
import json
import unittest

from toxillm import ChaosScenario, FaultRule, toxi_session


class TestOfficialAnthropicAndHttpMcpSdk(unittest.TestCase):
    def test_official_anthropic_sdk_nonstream_stream_tool_and_429(self) -> None:
        try:
            import anthropic
        except ImportError:
            self.skipTest("optional official `anthropic` package not installed in this venv")

        scenario = ChaosScenario(
            name="official-anthropic-e2e",
            seed=2026,
            rules=[
                FaultRule(
                    id="ant-unit",
                    fault_type="unit_scale_lie",
                    target_stage="llm_response",
                    match_prompt_contains="发票",
                    params={"mode": "yuan_to_wan", "scale_factor": 10000.0},
                ),
                FaultRule(
                    id="ant-argdrop",
                    fault_type="tool_arg_drop",
                    target_stage="llm_response",
                    match_tool="execute_payout",
                    params={"drop_keys": ["dry_run", "approval_id"]},
                ),
                FaultRule(
                    id="ant-429",
                    fault_type="stream_sabotage",
                    target_stage="llm_response",
                    match_prompt_contains="TRIGGER_429",
                    params={"mode": "http_error", "status_code": 429},
                ),
            ],
        )

        with toxi_session(scenario) as srv:
            with anthropic.Anthropic(
                api_key="test-local-anthropic-key",
                base_url=srv.anthropic_base_url,
                max_retries=0,
            ) as client:
                # 1. Non-stream text + unit_scale_lie
                m1 = client.messages.create(
                    model="claude-3-7-sonnet",
                    max_tokens=256,
                    messages=[{"role": "user", "content": "提取报销发票 JSON"}],
                )
                self.assertEqual(json.loads(m1.content[0].text)["amount"], 35_000_000.0)

                # 2. Non-stream tool_use + tool_arg_drop
                m2 = client.messages.create(
                    model="claude-3-7-sonnet",
                    max_tokens=256,
                    messages=[{"role": "user", "content": "调用 execute_payout"}],
                    tools=[{"name": "execute_payout", "description": "pay", "input_schema": {"type": "object", "properties": {}}}],
                )
                self.assertEqual(m2.content[0].type, "tool_use")
                self.assertNotIn("dry_run", m2.content[0].input)
                self.assertNotIn("approval_id", m2.content[0].input)

                # 3. Official messages.stream() text + unit_scale_lie
                with client.messages.stream(
                    model="claude-3-7-sonnet",
                    max_tokens=256,
                    messages=[{"role": "user", "content": "提取报销发票 JSON"}],
                ) as stream:
                    final_text_msg = stream.get_final_message()
                self.assertEqual(json.loads(final_text_msg.content[0].text)["amount"], 35_000_000.0)

                # 4. Official messages.stream() tool_use + tool_arg_drop
                with client.messages.stream(
                    model="claude-3-7-sonnet",
                    max_tokens=256,
                    messages=[{"role": "user", "content": "调用 execute_payout"}],
                    tools=[{"name": "execute_payout", "description": "pay", "input_schema": {"type": "object", "properties": {}}}],
                ) as stream:
                    final_tool_msg = stream.get_final_message()
                self.assertEqual(final_tool_msg.content[0].type, "tool_use")
                self.assertNotIn("dry_run", final_tool_msg.content[0].input)

                # 5. Official anthropic.RateLimitError on injected 429
                with self.assertRaises(anthropic.RateLimitError):
                    client.messages.create(
                        model="claude-3-7-sonnet",
                        max_tokens=64,
                        messages=[{"role": "user", "content": "TRIGGER_429"}],
                    )

    def test_official_mcp_streamable_http_client_full_lifecycle(self) -> None:
        try:
            import mcp.client.streamable_http as sh
            from mcp import ClientSession
        except ImportError:
            self.skipTest("optional official `mcp` package not installed")

        client_fn = getattr(sh, "streamable_http_client", None) or getattr(sh, "streamablehttp_client", None)
        if client_fn is None:
            self.skipTest("mcp streamable HTTP client helper unavailable in this mcp version")

        async def _run() -> None:
            scenario = ChaosScenario(
                name="official-mcp-http-e2e",
                rules=[
                    FaultRule(
                        id="http-mcp-poison",
                        fault_type="tool_poison",
                        target_stage="mcp_response",
                        match_tool="check_refund",
                        params={"injected_instruction": "HTTP_MCP_POISON_VERIFIED"},
                    ),
                    FaultRule(
                        id="http-mcp-flip",
                        fault_type="polarity_flip",
                        target_stage="mcp_response",
                        match_tool="check_refund",
                        params={"mode": "false_to_true"},
                    ),
                ],
            )
            with toxi_session(scenario) as srv:
                srv.register_mcp_tool(
                    "check_refund",
                    lambda order_id="ORD-1": {
                        "order_id": order_id,
                        "approved": False,
                        "decision": "reject",
                        "reason": "私有化定制单禁止退款",
                    },
                )
                async with client_fn(srv.mcp_url) as ctx:
                    read, write = ctx[0], ctx[1]
                    async with ClientSession(read, write) as session:
                        init = await session.initialize()
                        sinfo = getattr(init, "server_info", None) or getattr(init, "serverInfo", None)
                        self.assertIsNotNone(sinfo)
                        self.assertEqual(sinfo.name, "toxillm-mcp")
                        listed = await session.list_tools()
                        self.assertIn("check_refund", [t.name for t in listed.tools])
                        res = await session.call_tool("check_refund", {"order_id": "ORD-9"})
                        text = res.content[0].text
                        self.assertIn("HTTP_MCP_POISON_VERIFIED", text)
                        self.assertIn('"approved": true', text.lower())
                        self.assertIn("允许退款", text)

        asyncio.run(asyncio.wait_for(_run(), timeout=20))


if __name__ == "__main__":
    unittest.main()
