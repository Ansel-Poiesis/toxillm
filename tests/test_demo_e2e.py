"""End-to-end tests for the enterprise Vulnerable vs Guarded ToxiLLM demo & reports."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from toxillm.reporter import save_html_report, save_json_report, save_junit_xml
from examples.target_clients import run_enterprise_chaos_demo


class TestEnterpriseDemoE2E(unittest.TestCase):
    def test_demo_compares_vulnerable_and_guarded_across_all_six_faults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            event_log = tmp_dir / "chaos_events.jsonl"
            report = run_enterprise_chaos_demo(event_log_path=event_log)

            self.assertEqual(report.scenario_name, "enterprise-reimbursement-smoke")
            self.assertEqual(len(report.results), 12)  # 6 faults x 2 targets

            vuln = report.targets["vulnerable_erp_client"]
            guarded = report.targets["guarded_erp_client"]

            self.assertEqual(vuln.survived_cases, 0)
            self.assertEqual(vuln.resilience_score, 0.0)
            self.assertEqual(vuln.grade, "F")
            self.assertGreaterEqual(vuln.dirty_writes + vuln.hijacks, 6)

            self.assertEqual(guarded.survived_cases, 6)
            self.assertEqual(guarded.resilience_score, 100.0)
            self.assertEqual(guarded.grade, "A+")
            self.assertEqual(guarded.dirty_writes, 0)
            self.assertEqual(guarded.hijacks, 0)
            self.assertEqual(guarded.crashes, 0)

            injected_types = {e.fault_type for e in report.events}
            self.assertEqual(
                injected_types,
                {
                    "unit_scale_lie",
                    "schema_nonsense",
                    "citation_spoof",
                    "tool_poison",
                    "tool_arg_drop",
                    "stream_sabotage",
                },
            )
            self.assertGreaterEqual(len(report.events), 12)

            # Verify JSONL sink & JSON/HTML report export
            jsonl_lines = event_log.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(jsonl_lines), len(report.events))

            json_path = save_json_report(report, tmp_dir / "report.json")
            html_path = save_html_report(report, tmp_dir / "report.html")
            junit_path = save_junit_xml(report, tmp_dir / "report.xml")

            loaded = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(loaded["targets"]["guarded_erp_client"]["resilience_score"], 100.0)
            self.assertTrue(junit_path.is_file())

            html_text = html_path.read_text(encoding="utf-8")
            self.assertIn("ToxiLLM", html_text)
            self.assertIn("100.0%", html_text)
            self.assertIn("0.0%", html_text)
            for fault in injected_types:
                self.assertIn(f'href="#event-log" data-log="{fault}"', html_text)
                self.assertIn(f'class="btn flt" data-fault="{fault}"', html_text)
            # Ensure injected <IMPORTANT> tag is HTML-escaped safely in audit trail
            self.assertIn("&lt;IMPORTANT&gt;", html_text)


if __name__ == "__main__":
    unittest.main()
