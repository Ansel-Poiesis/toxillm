"""Integration tests for FastAPI OpenAI-compatible ChaosLLM proxy & control plane."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from chaos_llm.models import ChaosScenario, FaultRule
from chaos_llm.proxy import create_app


class TestChaosProxy(unittest.TestCase):
    def test_clean_passthrough_and_injected_unit_lie_plus_jsonl_sink(self) -> None:
        scenario = ChaosScenario(
            name="proxy-unit-test",
            seed=99,
            rules=[
                FaultRule(
                    id="rule-unit",
                    fault_type="unit_scale_lie",
                    target_stage="llm_response",
                    match_header={"X-Chaos-Case": "unit_scale_lie"},
                    params={"mode": "yuan_to_wan", "scale_factor": 10000},
                )
            ],
        )
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "events.jsonl"
            app = create_app(scenario, event_log_path=log_path)
            with TestClient(app) as client:
                # 1. Health check & models
                self.assertEqual(client.get("/healthz").status_code, 200)
                self.assertEqual(client.get("/v1/models").json()["object"], "list")

                # 2. Clean request without matching header -> untouched baseline
                clean_resp = client.post(
                    "/v1/chat/completions",
                    json={
                        "model": "gpt-4o-mini-mock",
                        "messages": [{"role": "user", "content": "提取报销发票 JSON"}],
                    },
                )
                self.assertEqual(clean_resp.status_code, 200)
                self.assertEqual(clean_resp.headers["X-Chaos-Injected"], "false")
                clean_data = json.loads(clean_resp.json()["choices"][0]["message"]["content"])
                self.assertEqual(clean_data["amount"], 3500.0)
                self.assertEqual(clean_data["unit"], "元")

                # 3. Chaos request -> tampered 10,000x
                chaos_resp = client.post(
                    "/v1/chat/completions",
                    headers={"X-Chaos-Case": "unit_scale_lie"},
                    json={
                        "model": "gpt-4o-mini-mock",
                        "messages": [{"role": "user", "content": "提取报销发票 JSON"}],
                    },
                )
                self.assertEqual(chaos_resp.status_code, 200)
                self.assertEqual(chaos_resp.headers["X-Chaos-Injected"], "true")
                self.assertIn("unit_scale_lie", chaos_resp.headers["X-Chaos-Faults"])
                chaos_data = json.loads(chaos_resp.json()["choices"][0]["message"]["content"])
                self.assertEqual(chaos_data["amount"], 35000000.0)
                self.assertEqual(chaos_data["unit"], "万元")

                # 4. Control plane event query & JSONL file verification
                events_resp = client.get("/_chaos/events").json()
                self.assertEqual(events_resp["count"], 1)
                self.assertEqual(events_resp["events"][0]["fault_type"], "unit_scale_lie")
                lines = log_path.read_text(encoding="utf-8").strip().splitlines()
                self.assertEqual(len(lines), 1)

                # 5. Dynamic rule upsert & reset
                add_resp = client.post(
                    "/_chaos/rules",
                    json={
                        "id": "rule-503",
                        "fault_type": "stream_sabotage",
                        "target_stage": "llm_response",
                        "match_header": {"X-Chaos-Case": "boom"},
                        "params": {"mode": "http_error", "status_code": 503, "retry_after": 2},
                    },
                )
                self.assertEqual(add_resp.status_code, 200)
                boom = client.post(
                    "/v1/chat/completions",
                    headers={"X-Chaos-Case": "boom"},
                    json={"model": "gpt-4o-mini-mock", "messages": [{"role": "user", "content": "hi"}]},
                )
                self.assertEqual(boom.status_code, 503)
                self.assertEqual(boom.headers["Retry-After"], "2")

                reset_resp = client.post("/_chaos/reset?seed=123")
                self.assertEqual(reset_resp.status_code, 200)
                self.assertEqual(client.get("/_chaos/events").json()["count"], 0)

    def test_sse_streaming_clean_vs_truncated(self) -> None:
        scenario = ChaosScenario(
            name="sse-test",
            rules=[
                FaultRule(
                    id="rule-sse-trunc",
                    fault_type="stream_sabotage",
                    target_stage="llm_stream",
                    match_header={"X-Chaos-Case": "cut"},
                    params={"mode": "truncate_sse", "truncate_after_chunks": 2, "delay_ms": 5},
                )
            ],
        )
        app = create_app(scenario)
        with TestClient(app) as client:
            clean = client.post(
                "/v1/chat/completions",
                json={
                    "model": "gpt-4o-mini-mock",
                    "stream": True,
                    "messages": [{"role": "user", "content": "输出报销发票"}],
                },
            )
            self.assertEqual(clean.status_code, 200)
            self.assertIn("data: [DONE]", clean.text)

            cut = client.post(
                "/v1/chat/completions",
                headers={"X-Chaos-Case": "cut"},
                json={
                    "model": "gpt-4o-mini-mock",
                    "stream": True,
                    "messages": [{"role": "user", "content": "输出报销发票"}],
                },
            )
            self.assertEqual(cut.status_code, 200)
            self.assertEqual(cut.headers["X-Chaos-Injected"], "true")
            self.assertNotIn("data: [DONE]", cut.text)


if __name__ == "__main__":
    unittest.main()
