"""End-to-end black-box tests using the official `openai.OpenAI` Python SDK over live TCP sockets."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from openai import OpenAI

from examples.real_agent_harness import run_real_sdk_harness
from toxillm.models import ChaosScenario, FaultRule
from toxillm.sdk import toxi_session


class TestRealOpenAISdkE2E(unittest.TestCase):
    def test_official_openai_sdk_streaming_and_nonstreaming_over_tcp(self) -> None:
        scenario = ChaosScenario(
            name="official-openai-sdk-e2e",
            seed=2026,
            rules=[
                FaultRule(
                    id="live-unit-lie",
                    fault_type="unit_scale_lie",
                    target_stage="llm_response",
                    params={"mode": "yuan_to_wan", "scale_factor": 10000.0},
                )
            ],
        )
        with toxi_session(scenario) as server:
            client = OpenAI(api_key="sk-local-test", base_url=server.base_url)

            # 1. Non-streaming official SDK call
            resp = client.chat.completions.create(
                model="gpt-4o-mini-mock",
                messages=[{"role": "user", "content": "提取报销发票 JSON"}],
            )
            parsed = json.loads(resp.choices[0].message.content or "{}")
            self.assertEqual(parsed["amount"], 35_000_000.0)
            self.assertEqual(parsed["unit"], "万元")

            # 2. Streaming official SDK call — semantic fault still fires!
            stream = client.chat.completions.create(
                model="gpt-4o-mini-mock",
                stream=True,
                messages=[{"role": "user", "content": "提取报销发票 JSON"}],
            )
            text = "".join((c.choices[0].delta.content or "") for c in stream if c.choices)
            parsed_s = json.loads(text)
            self.assertEqual(parsed_s["amount"], 35_000_000.0)
            self.assertEqual(parsed_s["unit"], "万元")
            server.assert_injected("unit_scale_lie", min_count=2)

    def test_real_agent_harness_runs_end_to_end_and_exports_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            report = run_real_sdk_harness(output_dir=out_dir)
            self.assertEqual(report.targets["naive_openai_agent"].resilience_score, 0.0)
            self.assertEqual(report.targets["guarded_openai_agent"].resilience_score, 100.0)
            self.assertTrue((out_dir / "resilience_report.html").is_file())
            self.assertTrue((out_dir / "resilience_junit.xml").is_file())
            self.assertTrue((out_dir / "real_sdk_trace.v1.jsonl").is_file())


if __name__ == "__main__":
    unittest.main()
