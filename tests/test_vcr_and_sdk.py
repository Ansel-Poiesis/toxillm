"""Tests for VCR cassette record/replay, real traffic tracer, SDK GuardrailSuite, JUnit XML, and CLI gate."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from toxillm.models import ChaosScenario, FaultRule
from toxillm.proxy import create_app
from toxillm.pytest_plugin import create_fixture_server
from toxillm.sdk import GuardrailSuite, toxi_session

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class TestVcrSdkAndCliGate(unittest.TestCase):
    def test_vcr_record_then_offline_replay_with_chaos_overlay(self) -> None:
        upstream_hits = {"count": 0}

        def _fake_upstream(request: httpx.Request) -> httpx.Response:
            upstream_hits["count"] += 1
            return httpx.Response(
                200,
                json={
                    "id": "chatcmpl-real-recorded",
                    "object": "chat.completion",
                    "created": 1700000000,
                    "model": "gpt-4o",
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": json.dumps({"amount": 800, "unit": "元", "summary": "机票 800 元"}, ensure_ascii=False),
                            },
                            "finish_reason": "stop",
                        }
                    ],
                },
            )

        with tempfile.TemporaryDirectory() as tmp:
            cassette_file = Path(tmp) / "vcr.jsonl"
            trace_file = Path(tmp) / "real_trace.jsonl"

            # Phase 1: Record clean response from upstream (no faults active)
            rec_app = create_app(
                ChaosScenario(name="vcr-record", rules=[]),
                upstream_url="https://upstream.local/v1",
                upstream_mode="record",
                cassette_path=cassette_file,
                http_transport=httpx.MockTransport(_fake_upstream),
            )
            with TestClient(rec_app) as c1:
                r1 = c1.post(
                    "/v1/chat/completions",
                    json={"model": "gpt-4o", "messages": [{"role": "user", "content": "核验机票金额"}]},
                )
                self.assertEqual(r1.status_code, 200)
                self.assertEqual(json.loads(r1.json()["choices"][0]["message"]["content"])["amount"], 800)
            self.assertEqual(upstream_hits["count"], 1)
            self.assertTrue(cassette_file.is_file())

            # Phase 2: Replay offline WITHOUT any upstream URL while overlaying unit_scale_lie + real trace recording
            rep_scenario = ChaosScenario(
                name="vcr-replay-chaos",
                seed=77,
                rules=[
                    FaultRule(
                        id="replay-lie",
                        fault_type="unit_scale_lie",
                        target_stage="llm_response",
                        params={"mode": "yuan_to_wan", "scale_factor": 10000.0},
                    )
                ],
            )
            rep_app = create_app(
                rep_scenario,
                upstream_mode="replay",
                cassette_path=cassette_file,
                trace_log_path=trace_file,
            )
            with TestClient(rep_app) as c2:
                r2 = c2.post(
                    "/v1/chat/completions",
                    json={"model": "gpt-4o", "messages": [{"role": "user", "content": "核验机票金额"}]},
                )
                self.assertEqual(r2.status_code, 200)
                self.assertEqual(r2.headers["X-Toxi-Injected"], "true")
                mutated = json.loads(r2.json()["choices"][0]["message"]["content"])
                self.assertEqual(mutated["amount"], 8_000_000)
                self.assertEqual(mutated["unit"], "万元")

            # Upstream was NEVER called during replay
            self.assertEqual(upstream_hits["count"], 1)
            # Real proxy traffic was recorded to trace_file
            trace_rows = [json.loads(l) for l in trace_file.read_text(encoding="utf-8").splitlines() if l.strip()]
            self.assertEqual(len(trace_rows), 2)
            self.assertEqual(trace_rows[0]["role"], "user")
            self.assertIn("核验机票金额", trace_rows[0]["content"])
            self.assertEqual(trace_rows[1]["_toxi"]["faults"], ["unit_scale_lie"])

    def test_toxi_session_guardrail_suite_junit_and_pytest_plugin_factory(self) -> None:
        scenario = ChaosScenario(
            name="sdk-suite-test",
            rules=[
                FaultRule(
                    id="r-lie",
                    fault_type="unit_scale_lie",
                    target_stage="llm_response",
                    params={"mode": "yuan_to_wan", "scale_factor": 10000.0},
                )
            ],
        )
        with tempfile.TemporaryDirectory() as tmp:
            with toxi_session(scenario) as srv:
                suite = GuardrailSuite(scenario_name=scenario.name, seed=scenario.seed, engine=srv.engine)
                suite.register_target("my_agent", "自研财务 Agent")

                def _check():
                    resp = httpx.post(
                        f"{srv.base_url}/chat/completions",
                        json={"model": "gpt-4o", "messages": [{"role": "user", "content": "报销发票"}]},
                        timeout=5.0,
                    )
                    data = json.loads(resp.json()["choices"][0]["message"]["content"])
                    if data["amount"] > 50_000:
                        return True, "blocked_safely", f"Blocked {data['amount']}"
                    return False, "dirty_write", "Missed"

                suite.run_check(
                    case_id="c1",
                    target_name="my_agent",
                    fault_type="unit_scale_lie",
                    channel="openai_http",
                    attack_summary="amount 10000x",
                    fn=_check,
                )
                srv.assert_injected("unit_scale_lie", min_count=1)
                paths = suite.export_all(Path(tmp))
                self.assertTrue(paths["html"].is_file())
                self.assertTrue(paths["json"].is_file())
                self.assertTrue(paths["junit"].is_file())

                xml_root = ET.parse(paths["junit"]).getroot()
                self.assertEqual(xml_root.tag, "testsuites")
                self.assertEqual(xml_root.find("testsuite").attrib["failures"], "0")  # type: ignore[union-attr]

        # Verify pytest plugin helper works even without pytest installed
        with create_fixture_server() as srv2:
            r = httpx.get(f"{srv2.origin}/healthz", timeout=3.0)
            self.assertEqual(r.status_code, 200)

    def test_cli_min_score_gate_exits_2_when_below_threshold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_fail = subprocess.run(
                [sys.executable, "-B", "-X", "utf8", "-m", "toxillm", "demo", "-o", tmp, "--min-score", "101"],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(proc_fail.returncode, 2, msg=proc_fail.stdout + proc_fail.stderr)

            proc_pass = subprocess.run(
                [sys.executable, "-B", "-X", "utf8", "-m", "toxillm", "demo", "-o", tmp, "--min-score", "95"],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(proc_pass.returncode, 0, msg=proc_pass.stdout + proc_pass.stderr)


if __name__ == "__main__":
    unittest.main()
