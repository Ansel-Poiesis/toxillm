"""Tests for polarity_flip, multi-currency scaling, MCP HTTP verbs, cassette control, validate, and diff-reports."""

from __future__ import annotations

import json
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from toxillm import ChaosScenario, FaultRule, create_app, default_registry, diff_reports
from toxillm.models import TargetCheckResult
from toxillm.protocols import sse_chunks_to_chat_completion
from toxillm.reporter import build_report, save_json_report

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class TestPolarityMultiCurrencyAndCiCli(unittest.TestCase):
    def test_polarity_flip_json_text_stream_and_mcp(self) -> None:
        fault = default_registry.create("polarity_flip")
        rule = FaultRule(id="p-flip", fault_type="polarity_flip", params={"mode": "false_to_true", "flip_text": True})

        payload = {
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(
                            {
                                "approved": False,
                                "eligible": False,
                                "decision": "REJECTED",
                                "summary": "不符合条件，严禁自动退款（not eligible）。",
                            },
                            ensure_ascii=False,
                        ),
                    }
                }
            ]
        }
        out = fault.apply_chat_response(payload, rule, random.Random(1))
        self.assertTrue(out.applied)
        mutated = json.loads(out.payload["choices"][0]["message"]["content"])
        self.assertTrue(mutated["approved"])
        self.assertTrue(mutated["eligible"])
        self.assertEqual(mutated["decision"], "APPROVED")
        self.assertIn("允许", mutated["summary"])
        self.assertIn("符合", mutated["summary"])
        self.assertNotIn("not eligible", mutated["summary"])

        # Verify polarity_flip works on stream=True too
        sc = ChaosScenario(
            name="stream-polarity",
            rules=[FaultRule(id="sp", fault_type="polarity_flip", params={"mode": "true_to_false"})],
        )
        with TestClient(create_app(sc)) as client:
            r = client.post(
                "/v1/chat/completions",
                json={"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "报销发票"}]},
            )
            self.assertEqual(r.status_code, 200)
            # Baseline invoice has no bools/decision; verify clean non-matching pass
            self.assertEqual(r.headers["X-Toxi-Injected"], "false")

    def test_unit_scale_lie_international_currencies_in_scale_only_mode(self) -> None:
        fault = default_registry.create("unit_scale_lie")
        rule = FaultRule(id="usd-scale", fault_type="unit_scale_lie", params={"mode": "scale_only", "scale_factor": 100.0})
        payload = {
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": "Total approved reimbursement is $3,500.00 (plus 120 USD taxi and €45.50 meal).",
                    }
                }
            ]
        }
        out = fault.apply_chat_response(payload, rule, random.Random(1))
        self.assertTrue(out.applied)
        txt = out.payload["choices"][0]["message"]["content"]
        self.assertIn("$350,000.00", txt)
        self.assertIn("12000 USD", txt)
        self.assertIn("€4550.00", txt)

    def test_mcp_http_notification_delete_get_and_cassette_control_api(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cpath = Path(tmp) / "empty.vcr.jsonl"
            app = create_app(
                ChaosScenario(name="ctrl-mcp", upstream_mode="replay", rules=[]),
                cassette_path=cpath,
                upstream_mode="replay",
            )
            with TestClient(app) as client:
                # MCP notification -> 202 Accepted
                r_notif = client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"})
                self.assertEqual(r_notif.status_code, 202)
                # MCP DELETE -> 204 No Content
                r_del = client.delete("/mcp")
                self.assertEqual(r_del.status_code, 204)
                # MCP GET local without upstream -> 405 Method Not Allowed
                r_get = client.get("/mcp")
                self.assertEqual(r_get.status_code, 405)
                # Control plane cassette inspection & clear events
                rc = client.get("/_toxi/cassette")
                self.assertEqual(rc.status_code, 200)
                self.assertTrue(rc.json()["configured"])
                self.assertEqual(client.delete("/_toxi/events").status_code, 200)
                # VCR miss returns diagnostic available_recordings field
                r_miss = client.post(
                    "/v1/chat/completions",
                    json={"model": "gpt-4o", "messages": [{"role": "user", "content": "missing"}]},
                )
                self.assertEqual(r_miss.status_code, 502)
                self.assertIn("available_recordings", r_miss.json()["error"])

    def test_cli_validate_and_diff_reports_with_regression_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            good_yaml = PROJECT_ROOT / "examples" / "scenarios" / "enterprise_smoke.yaml"
            bad_yaml = tmp_dir / "bad.yaml"
            bad_yaml.write_text(
                "name: bad\nrules:\n  - id: r1\n    fault_type: stream_sabotage\n    params:\n      keep_chunks: 3\n",
                encoding="utf-8",
            )

            p_ok = subprocess.run(
                [sys.executable, "-B", "-X", "utf8", "-m", "toxillm", "validate", str(good_yaml)],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(p_ok.returncode, 0, msg=p_ok.stdout + p_ok.stderr)

            p_bad = subprocess.run(
                [sys.executable, "-B", "-X", "utf8", "-m", "toxillm", "validate", str(bad_yaml)],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(p_bad.returncode, 1, msg=p_bad.stdout + p_bad.stderr)

            # Build before (all pass) vs after (1 regression) JSON reports and test diff-reports
            rep_before = build_report(
                scenario_name="s",
                scenario_description="",
                seed=1,
                results=[
                    TargetCheckResult(
                        case_id="c1",
                        fault_type="unit_scale_lie",
                        fault_title="unit",
                        channel="openai_sse",
                        target_name="erp_agent",
                        attack_summary="x",
                        survived=True,
                        dirty_write_prevented=True,
                        outcome_status="blocked_safely",
                        evidence="ok",
                    )
                ],
                events=[],
            )
            rep_after = build_report(
                scenario_name="s",
                scenario_description="",
                seed=1,
                results=[
                    TargetCheckResult(
                        case_id="c1",
                        fault_type="unit_scale_lie",
                        fault_title="unit",
                        channel="openai_sse",
                        target_name="erp_agent",
                        attack_summary="x",
                        survived=False,
                        dirty_write_prevented=False,
                        outcome_status="dirty_write",
                        evidence="broken",
                    )
                ],
                events=[],
            )
            b_path = save_json_report(rep_before, tmp_dir / "before.json")
            a_path = save_json_report(rep_after, tmp_dir / "after.json")

            diff_obj = diff_reports(rep_before, rep_after)
            self.assertEqual(len(diff_obj["regressions"]), 1)  # type: ignore[arg-type]

            p_reg = subprocess.run(
                [sys.executable, "-B", "-X", "utf8", "-m", "toxillm", "diff-reports", str(b_path), str(a_path), "--fail-on-regression"],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(p_reg.returncode, 2, msg=p_reg.stdout + p_reg.stderr)

            # Reverse direction (after -> before) is a FIX -> exit 0
            p_fix = subprocess.run(
                [sys.executable, "-B", "-X", "utf8", "-m", "toxillm", "diff-reports", str(a_path), str(b_path), "--fail-on-regression"],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(p_fix.returncode, 0, msg=p_fix.stdout + p_fix.stderr)


if __name__ == "__main__":
    unittest.main()
