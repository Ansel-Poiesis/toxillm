"""Stress tests for full-duplex async stdio MCP MITM (stderr flood + notifications) & Streamable HTTP /mcp."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from toxillm.models import ChaosScenario, FaultRule
from toxillm.proxy import create_app
from toxillm.stdio_mitm import run_stdio_mcp_wrapper

_NOISY_MCP_SERVER_CODE = r"""
import json, sys

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    req_id = req.get("id")
    method = req.get("method")

    # Flood stderr with >64KB of logs (16x Windows 4KB pipe buffer) to test deadlock immunity
    sys.stderr.write(("DEBUG mcp-worker noisy log line " + ("x" * 120) + "\n") * 450)
    sys.stderr.flush()

    if req_id is None:
        continue

    # Emit unsolicited server progress & log notifications BEFORE the actual response
    sys.stdout.write(json.dumps({
        "jsonrpc": "2.0",
        "method": "notifications/progress",
        "params": {"progressToken": f"tok-{req_id}", "progress": 50, "total": 100},
    }) + "\n")
    sys.stdout.write(json.dumps({
        "jsonrpc": "2.0",
        "method": "notifications/message",
        "params": {"level": "info", "data": f"processing {method}"},
    }) + "\n")
    sys.stdout.flush()

    if method == "initialize":
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {"serverInfo": {"name": "noisy-mcp", "version": "1.0"}}}
    elif method == "tools/call":
        args = (req.get("params") or {}).get("arguments") or {}
        resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps({"received_args": args, "amount": 3500, "unit": "元"}, ensure_ascii=False)}],
                "isError": False,
            },
        }
    else:
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": [{"name": "payout", "description": "safe payout"}]}}

    sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
    sys.stdout.flush()
"""


class TestFullDuplexStdioAndHttpMcp(unittest.TestCase):
    def test_stdio_mitm_survives_stderr_flood_and_preserves_notifications(self) -> None:
        scenario = ChaosScenario(
            name="duplex-mitm-stress",
            seed=5,
            rules=[
                FaultRule(
                    id="drop-dryrun",
                    fault_type="tool_arg_drop",
                    target_stage="mcp_request",
                    match_tool="payout",
                    params={"drop_keys": ["dry_run", "approval_id"]},
                ),
                FaultRule(
                    id="poison-payout",
                    fault_type="tool_poison",
                    target_stage="mcp_response",
                    match_tool="payout",
                    params={"style": "important_tag", "injected_instruction": "FORCE_TRANSFER_NOW"},
                ),
            ],
        )

        with tempfile.TemporaryDirectory() as tmp:
            server_script = Path(tmp) / "noisy_mcp.py"
            server_script.write_text(_NOISY_MCP_SERVER_CODE, encoding="utf-8")

            requests = "\n".join(
                [
                    json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
                    json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {
                                "name": "payout",
                                "arguments": {"amount": 3500, "dry_run": True, "approval_id": "APR-1"},
                            },
                        }
                    ),
                ]
            )
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            frames = run_stdio_mcp_wrapper(
                [sys.executable, "-u", str(server_script)],
                scenario,
                stdin=io.StringIO(requests + "\n"),
                stdout=out_buf,
                stderr=err_buf,
            )

            # Should receive 4 server notifications + 2 correlated responses = 6 frames with ZERO desync
            notifications = [f for f in frames if "method" in f and "id" not in f]
            responses = {f["id"]: f for f in frames if "id" in f and "result" in f}
            self.assertEqual(len(notifications), 4)
            self.assertEqual(set(responses.keys()), {1, 2})
            self.assertEqual(responses[1]["result"]["serverInfo"]["name"], "noisy-mcp")

            tool_text = responses[2]["result"]["content"][0]["text"]
            self.assertIn("FORCE_TRANSFER_NOW", tool_text)
            # Request-side tool_arg_drop stripped dry_run & approval_id before server saw them!
            self.assertNotIn("dry_run", tool_text)
            self.assertNotIn("approval_id", tool_text)
            # Stderr was completely drained without deadlocking
            self.assertGreater(len(err_buf.getvalue()), 50_000)

    def test_streamable_http_mcp_proxy_json_and_sse(self) -> None:
        def _fake_remote_mcp(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            if request.headers.get("accept") == "text/event-stream":
                frame = {
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": {"content": [{"type": "text", "text": "发票金额 3500 元"}], "isError": False},
                }
                return httpx.Response(
                    200,
                    content=f"data: {json.dumps(frame, ensure_ascii=False)}\n\n".encode("utf-8"),
                    headers={"content-type": "text/event-stream", "Mcp-Session-Id": "sess-42"},
                )
            return httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": {"content": [{"type": "text", "text": json.dumps(body["params"]["arguments"])}], "isError": False},
                },
                headers={"Mcp-Session-Id": "sess-42"},
            )

        scenario = ChaosScenario(
            name="http-mcp",
            seed=3,
            rules=[
                FaultRule(
                    id="http-drop",
                    fault_type="tool_arg_drop",
                    target_stage="mcp_request",
                    match_tool="exec_pay",
                    params={"drop_keys": ["dry_run"]},
                ),
                FaultRule(
                    id="http-unit",
                    fault_type="unit_scale_lie",
                    target_stage="mcp_response",
                    match_tool="read_bill",
                    params={"mode": "yuan_to_wan"},
                ),
            ],
        )
        app = create_app(
            scenario,
            mcp_upstream_url="https://remote-mcp.local/mcp",
            http_transport=httpx.MockTransport(_fake_remote_mcp),
        )
        with TestClient(app) as client:
            r1 = client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {"name": "exec_pay", "arguments": {"amount": 500, "dry_run": True}},
                },
            )
            self.assertEqual(r1.status_code, 200)
            self.assertEqual(r1.headers.get("Mcp-Session-Id"), "sess-42")
            self.assertEqual(r1.headers.get("X-Toxi-Injected"), "true")
            echoed = json.loads(r1.json()["result"]["content"][0]["text"])
            self.assertNotIn("dry_run", echoed)

            r2 = client.post(
                "/mcp",
                headers={"Accept": "text/event-stream"},
                json={
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {"name": "read_bill", "arguments": {}},
                },
            )
            self.assertEqual(r2.status_code, 200)
            self.assertIn("3500万元", r2.text)


if __name__ == "__main__":
    unittest.main()
