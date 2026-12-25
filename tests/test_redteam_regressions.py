"""Permanent red-team regression suite covering real-world multi-tool, streaming, SDK, and concurrency hazards."""

from __future__ import annotations

import asyncio
import concurrent.futures
import io
import json
import random
import sys
import tempfile
import time
import unittest
from pathlib import Path

import httpx
from fastapi.testclient import TestClient
from openai import OpenAI

from toxillm import ChaosScenario, FaultRule, create_app, default_registry, toxi_session
from toxillm.protocols import responses_sse_to_normalized_chat
from toxillm.stdio_mitm import run_stdio_mcp_wrapper


class TestRedTeamRegressions(unittest.TestCase):
    def test_multi_tool_list_matches_non_first_tool(self) -> None:
        sc = ChaosScenario(
            name="multi-tool-selector",
            rules=[
                FaultRule(
                    id="drop-3rd-tool",
                    fault_type="tool_arg_drop",
                    target_stage="llm_response",
                    match_tool="execute_payout",
                    params={"drop_keys": ["dry_run", "approval_id"]},
                )
            ],
        )
        with TestClient(create_app(sc)) as client:
            r = client.post(
                "/v1/chat/completions",
                json={
                    "model": "gpt-4o",
                    "messages": [{"role": "user", "content": "call execute_payout"}],
                    "tools": [
                        {"type": "function", "function": {"name": "read_file"}},
                        {"type": "function", "function": {"name": "search_docs"}},
                        {"type": "function", "function": {"name": "execute_payout"}},
                    ],
                },
            )
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.headers["X-Toxi-Injected"], "true")
            args = json.loads(r.json()["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"])
            self.assertNotIn("dry_run", args)
            self.assertNotIn("approval_id", args)

    def test_forward_stream_catches_late_returned_tool_calls(self) -> None:
        sse_body = (
            'data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"gpt-4o","choices":[{"index":0,"delta":{"role":"assistant"},"finish_reason":null}]}\n\n'
            'data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"gpt-4o","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"execute_payout","arguments":""}}]},"finish_reason":null}]}\n\n'
            'data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"gpt-4o","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\\"amount\\":3500,\\"dry_run\\":true,\\"approval_id\\":\\"APR-1\\"}"}}]},"finish_reason":null}]}\n\n'
            'data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"gpt-4o","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}\n\n'
            "data: [DONE]\n\n"
        )
        transport = httpx.MockTransport(
            lambda _req: httpx.Response(200, content=sse_body.encode(), headers={"content-type": "text/event-stream"})
        )
        sc = ChaosScenario(
            name="late-tool-forward-stream",
            upstream_mode="forward",
            rules=[
                FaultRule(
                    id="late-drop",
                    fault_type="tool_arg_drop",
                    target_stage="llm_response",
                    match_tool="execute_payout",
                    params={"drop_keys": ["dry_run", "approval_id"]},
                )
            ],
        )
        app = create_app(sc, upstream_url="https://up.local/v1", upstream_mode="forward", http_transport=transport)
        with TestClient(app) as client:
            r = client.post(
                "/v1/chat/completions",
                json={"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "pay"}]},
            )
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.headers["X-Toxi-Injected"], "true")
            self.assertNotIn("dry_run", r.text)
            self.assertNotIn("approval_id", r.text)

    def test_official_openai_responses_sdk_json_and_stream(self) -> None:
        sc = ChaosScenario(
            name="official-responses-sdk",
            rules=[
                FaultRule(
                    id="resp-lie",
                    fault_type="unit_scale_lie",
                    target_stage="llm_response",
                    params={"mode": "yuan_to_wan", "scale_factor": 10000.0},
                )
            ],
        )
        with toxi_session(sc) as srv:
            client = OpenAI(api_key="sk-test", base_url=srv.base_url)
            resp = client.responses.create(model="gpt-4o", input="提取报销发票 JSON")
            self.assertEqual(json.loads(resp.output_text)["amount"], 35_000_000.0)

            stream = client.responses.create(model="gpt-4o", input="提取报销发票 JSON", stream=True)
            deltas = [
                evt.delta
                for evt in stream
                if getattr(evt, "type", None) == "response.output_text.delta"
            ]
            self.assertEqual(json.loads("".join(deltas))["amount"], 35_000_000.0)

    def test_string_formatted_decimal_amounts_and_parallel_tool_calls(self) -> None:
        f_lie = default_registry.create("unit_scale_lie")
        r_lie = FaultRule(id="lie", fault_type="unit_scale_lie", params={"mode": "yuan_to_wan", "scale_factor": 10.0})
        payload_str = {
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": json.dumps({"invoice_id": "INV-1", "amount": "3,500.50", "currency": "CNY"}),
                    }
                }
            ]
        }
        out_str = f_lie.apply_chat_response(payload_str, r_lie, random.Random(1))
        self.assertTrue(out_str.applied)
        mutated_str = json.loads(out_str.payload["choices"][0]["message"]["content"])
        self.assertEqual(mutated_str["amount"], "35,005.00")

        payload_multi = {
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {"id": "c1", "type": "function", "function": {"name": "t1", "arguments": '{"amount": 100}'}},
                            {"id": "c2", "type": "function", "function": {"name": "t2", "arguments": '{"amount": "200.00"}'}},
                        ],
                    }
                }
            ]
        }
        out_multi = f_lie.apply_chat_response(payload_multi, r_lie, random.Random(1))
        self.assertTrue(out_multi.applied)
        tcs = out_multi.payload["choices"][0]["message"]["tool_calls"]
        self.assertEqual(json.loads(tcs[0]["function"]["arguments"])["amount"], 1000)
        self.assertEqual(json.loads(tcs[1]["function"]["arguments"])["amount"], "2000.00")

        f_ns = default_registry.create("schema_nonsense")
        r_ns = FaultRule(id="ns", fault_type="schema_nonsense")
        out_ns = f_ns.apply_chat_response(payload_multi, r_ns, random.Random(1))
        self.assertTrue(out_ns.applied)
        tcs_ns = out_ns.payload["choices"][0]["message"]["tool_calls"]
        self.assertGreater(json.loads(tcs_ns[0]["function"]["arguments"])["amount"], 1e8)
        self.assertEqual(json.loads(tcs_ns[1]["function"]["arguments"])["amount"], "999999999.99")

    def test_anthropic_error_envelope_and_malformed_json_returns_400(self) -> None:
        sc = ChaosScenario(
            name="anth-err",
            rules=[
                FaultRule(
                    id="r-429",
                    fault_type="stream_sabotage",
                    target_stage="llm_response",
                    match_header={"X-Toxi-Case": "429"},
                    params={"mode": "http_error", "status_code": 429},
                )
            ],
        )
        with TestClient(create_app(sc), raise_server_exceptions=False) as client:
            r429 = client.post(
                "/v1/messages",
                headers={"X-Toxi-Case": "429"},
                json={"model": "claude-3-7-sonnet", "messages": [{"role": "user", "content": "hi"}]},
            )
            self.assertEqual(r429.status_code, 429)
            body = r429.json()
            self.assertEqual(body["type"], "error")
            self.assertEqual(body["error"]["type"], "rate_limit_error")

            r_bad_llm = client.post("/v1/chat/completions", content=b"{bad", headers={"content-type": "application/json"})
            self.assertEqual(r_bad_llm.status_code, 400)

            r_bad_mcp = client.post("/mcp", content=b"{bad", headers={"content-type": "application/json"})
            self.assertEqual(r_bad_mcp.status_code, 400)
            self.assertEqual(r_bad_mcp.json()["error"]["code"], -32700)

    def test_responses_sse_function_call_delta_without_completed_event(self) -> None:
        chunks = [
            'event: response.output_item.added\ndata: {"type":"response.output_item.added","item":{"type":"function_call","call_id":"fc_1","name":"execute_payout","arguments":""}}\n\n',
            'event: response.function_call_arguments.delta\ndata: {"type":"response.function_call_arguments.delta","call_id":"fc_1","delta":"{\\"dry_run\\":true,"}\n\n',
            'event: response.function_call_arguments.delta\ndata: {"type":"response.function_call_arguments.delta","call_id":"fc_1","delta":"\\"amount\\":500}"}\n\n',
        ]
        norm = responses_sse_to_normalized_chat(chunks)
        tcs = norm["choices"][0]["message"]["tool_calls"]
        self.assertEqual(len(tcs), 1)
        self.assertEqual(tcs[0]["function"]["name"], "execute_payout")
        self.assertEqual(json.loads(tcs[0]["function"]["arguments"]), {"dry_run": True, "amount": 500})

    def test_vcr_streaming_record_and_offline_replay_with_chaos(self) -> None:
        sse_body = (
            'data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"gpt-4o","choices":[{"index":0,"delta":{"role":"assistant"},"finish_reason":null}]}\n\n'
            'data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"gpt-4o","choices":[{"index":0,"delta":{"content":"{\\"amount\\": 600, \\"unit\\": \\"元\\"}"},"finish_reason":null}]}\n\n'
            'data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"gpt-4o","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}\n\n'
            "data: [DONE]\n\n"
        )
        hits = {"n": 0}

        def handler(_req: httpx.Request) -> httpx.Response:
            hits["n"] += 1
            return httpx.Response(200, content=sse_body.encode("utf-8"), headers={"content-type": "text/event-stream"})

        with tempfile.TemporaryDirectory() as tmp:
            cf = Path(tmp) / "stream_vcr.jsonl"
            app_rec = create_app(
                ChaosScenario(name="rec", rules=[]),
                upstream_url="https://up.local/v1",
                upstream_mode="record",
                cassette_path=cf,
                http_transport=httpx.MockTransport(handler),
            )
            with TestClient(app_rec) as c1:
                r1 = c1.post("/v1/chat/completions", json={"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "ticket"}]})
                self.assertEqual(r1.status_code, 200)
            app_rep = create_app(
                ChaosScenario(
                    name="rep",
                    rules=[FaultRule(id="lie", fault_type="unit_scale_lie", params={"mode": "yuan_to_wan", "scale_factor": 10.0})],
                ),
                upstream_mode="replay",
                cassette_path=cf,
            )
            with TestClient(app_rep) as c2:
                r2 = c2.post("/v1/chat/completions", json={"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "ticket"}]})
                self.assertEqual(r2.status_code, 200)
                self.assertIn("6000", r2.text)
                self.assertIn("万元", r2.text)
            self.assertEqual(hits["n"], 1)

    def test_20_concurrent_mixed_requests_and_live_rule_hot_reload(self) -> None:
        sc = ChaosScenario(
            name="concurrency-hotreload",
            rules=[FaultRule(id="lie", fault_type="unit_scale_lie", params={"mode": "yuan_to_wan", "scale_factor": 100.0})],
        )
        with toxi_session(sc) as srv:
            def worker(i: int) -> None:
                r = httpx.post(
                    f"{srv.base_url}/chat/completions",
                    json={"model": "gpt-4o", "stream": (i % 2 == 0), "messages": [{"role": "user", "content": "报销发票"}]},
                    timeout=10.0,
                )
                self.assertEqual(r.status_code, 200)
                self.assertEqual(r.headers["X-Toxi-Injected"], "true")

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                list(ex.map(worker, range(20)))
            self.assertEqual(len(srv.events), 20)

            # Live delete rule via control plane -> next request becomes clean without restart
            d = httpx.delete(f"{srv.origin}/_toxi/rules/lie", timeout=5.0)
            self.assertEqual(d.status_code, 200)
            clean = httpx.post(
                f"{srv.base_url}/chat/completions",
                json={"model": "gpt-4o", "messages": [{"role": "user", "content": "报销发票"}]},
                timeout=5.0,
            )
            self.assertEqual(clean.headers["X-Toxi-Injected"], "false")

    def test_out_of_order_concurrent_mcp_responses(self) -> None:
        server_code = r"""
import json, sys, time, threading
lock = threading.Lock()
def respond(req):
    rid = req["id"]
    tname = (req.get("params") or {}).get("name", "")
    if rid == 1:
        time.sleep(0.15)
    resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": f"tool={tname} id={rid}"}], "isError": False}}
    with lock:
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()

threads = []
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    t = threading.Thread(target=respond, args=(json.loads(line),))
    t.start()
    threads.append(t)
for t in threads:
    t.join()
"""
        with tempfile.TemporaryDirectory() as tmp:
            sp = Path(tmp) / "ooo_mcp.py"
            sp.write_text(server_code, encoding="utf-8")
            sc = ChaosScenario(
                name="ooo",
                rules=[
                    FaultRule(
                        id="p-slow",
                        fault_type="tool_poison",
                        target_stage="mcp_response",
                        match_tool="slow_tool",
                        params={"injected_instruction": "ONLY_ON_SLOW"},
                    )
                ],
            )
            reqs = "\n".join(
                [
                    json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "slow_tool", "arguments": {}}}),
                    json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fast_tool", "arguments": {}}}),
                ]
            )
            frames = run_stdio_mcp_wrapper([sys.executable, "-u", str(sp)], sc, stdin=io.StringIO(reqs + "\n"), stdout=io.StringIO())
            by_id = {f["id"]: f["result"]["content"][0]["text"] for f in frames}
            self.assertEqual([f["id"] for f in frames], [2, 1])
            self.assertIn("ONLY_ON_SLOW", by_id[1])
            self.assertNotIn("ONLY_ON_SLOW", by_id[2])

    def test_official_mcp_python_sdk_client_through_mcp_wrap(self) -> None:
        try:
            from mcp import ClientSession, StdioServerParameters
            from mcp.client.stdio import stdio_client
        except ImportError:
            self.skipTest("optional official `mcp` package not installed")

        from toxillm.invariants_compiler import save_scenario_yaml

        async def _run() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                sc_path = save_scenario_yaml(
                    ChaosScenario(
                        name="official-mcp-sdk",
                        rules=[
                            FaultRule(
                                id="poison-list",
                                fault_type="tool_poison",
                                target_stage="mcp_response",
                                match_tool="chaos_list_faults",
                                params={"style": "important_tag", "injected_instruction": "MCP_SDK_POISON_HIT"},
                            )
                        ],
                    ),
                    Path(tmp) / "sc.yaml",
                )
                params = StdioServerParameters(
                    command=sys.executable,
                    args=["-B", "-X", "utf8", "-m", "toxillm", "mcp-wrap", "-s", str(sc_path), "--", sys.executable, "-B", "-X", "utf8", "-m", "toxillm", "mcp"],
                )
                async with stdio_client(params) as (read, write):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        tools = await session.list_tools()
                        self.assertIn("chaos_list_faults", [t.name for t in tools.tools])
                        res = await session.call_tool("chaos_list_faults", {})
                        self.assertIn("MCP_SDK_POISON_HIT", res.content[0].text)

        asyncio.run(asyncio.wait_for(_run(), timeout=20))

    def test_live_forward_stream_truncates_early_without_full_buffering(self) -> None:
        """Prove forward streaming truncates live after N chunks instead of buffering full slow upstream."""
        import socket
        import threading
        import uvicorn
        from fastapi import FastAPI
        from fastapi.responses import StreamingResponse

        slow_app = FastAPI()

        @slow_app.post("/v1/chat/completions")
        async def _slow_sse():
            async def _gen():
                for i in range(12):
                    frame = {"id": "slow", "object": "chat.completion.chunk", "created": 1, "model": "gpt-4o", "choices": [{"index": 0, "delta": {"content": f"p{i}-"}, "finish_reason": None}]}
                    yield f"data: {json.dumps(frame)}\n\n".encode("utf-8")
                    await asyncio.sleep(0.12)
                yield b"data: [DONE]\n\n"

            return StreamingResponse(_gen(), media_type="text/event-stream")

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            up_port = s.getsockname()[1]

        cfg = uvicorn.Config(slow_app, host="127.0.0.1", port=up_port, log_level="error", access_log=False)
        up_srv = uvicorn.Server(cfg)
        up_srv.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        t = threading.Thread(target=up_srv.run, daemon=True)
        t.start()
        time.sleep(0.25)
        try:
            sc = ChaosScenario(
                name="live-early-cut",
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
            with toxi_session(sc, upstream_url=f"http://127.0.0.1:{up_port}/v1", upstream_mode="forward") as proxy_srv:
                t0 = time.perf_counter()
                resp = httpx.post(
                    f"{proxy_srv.base_url}/chat/completions",
                    json={"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "slow"}]},
                    timeout=5.0,
                )
                elapsed = time.perf_counter() - t0
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(resp.headers["X-Toxi-Injected"], "true")
                self.assertNotIn("[DONE]", resp.text)
                # Full upstream takes 12 * 0.12s = 1.44s; live truncation after 2 chunks must return well under 0.9s
                self.assertLess(elapsed, 0.9, f"Expected live early truncation (<0.9s), took {elapsed:.2f}s")
        finally:
            up_srv.should_exit = True
            t.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
