"""End-to-end tests for real SQLite ERP drill, `toxillm init`, and `toxillm cassette-info`."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from examples.sqlite_erp_drill import run_sqlite_erp_drill
from toxillm.cassette import VCRCassette

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class TestSqliteDrillAndDeveloperCli(unittest.TestCase):
    def test_real_sqlite_erp_drill_proves_dirty_writes_vs_zero_dirty_writes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            report, snapshots = run_sqlite_erp_drill(output_dir=out_dir)

            self.assertEqual(report.targets["vulnerable_sqlite_agent"].resilience_score, 0.0)
            self.assertEqual(report.targets["guarded_sqlite_agent"].resilience_score, 100.0)

            vuln = snapshots["vulnerable_erp.db"]
            guard = snapshots["guarded_erp.db"]

            # Vulnerable real SQLite DB suffered 3 dirty ledger rows + 2 dangerous payouts!
            self.assertEqual(len(vuln["reimbursements"]), 3)
            self.assertEqual(vuln["reimbursements"][0]["amount"], 35_000_000.0)
            self.assertEqual(vuln["reimbursements"][1]["quantity"], -2)
            self.assertEqual(len(vuln["payout_transfers"]), 2)
            statuses = {row["status"] for row in vuln["payout_transfers"]}
            self.assertEqual(statuses, {"LIVE_PAYOUT_SENT", "UNAUTHORIZED_WIRE_SENT"})

            # Guarded real SQLite DB kept 0 dirty rows and quarantined all 5 attacks!
            self.assertEqual(len(guard["reimbursements"]), 0)
            self.assertEqual(len(guard["payout_transfers"]), 0)
            self.assertEqual(len(guard["audit_quarantine"]), 5)

            self.assertTrue((out_dir / "resilience_report.html").is_file())
            self.assertTrue((out_dir / "resilience_junit.xml").is_file())
            self.assertTrue((out_dir / "sqlite_ledger_audit.json").is_file())

    def test_cli_init_generates_working_starter_test_and_cassette_info(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            init_proc = subprocess.run(
                [sys.executable, "-B", "-X", "utf8", "-m", "toxillm", "init", str(tmp_dir)],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(init_proc.returncode, 0, msg=init_proc.stdout + init_proc.stderr)
            self.assertTrue((tmp_dir / "toxillm.yaml").is_file())
            self.assertTrue((tmp_dir / "test_toxillm_guardrails.py").is_file())

            # Execute the generated starter test file verbatim to prove it runs out of the box!
            run_starter = subprocess.run(
                [sys.executable, "-B", "-X", "utf8", "-m", "unittest", "discover", "-s", str(tmp_dir), "-p", "test_*.py", "-v"],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(run_starter.returncode, 0, msg=run_starter.stdout + run_starter.stderr)

            # Verify cassette-info CLI on a real recorded cassette
            cfile = tmp_dir / "sample.cassette.jsonl"
            cassette = VCRCassette(cfile)
            cassette.record(
                fingerprint="abc1234567890000",
                protocol="openai_chat",
                stream=True,
                model="gpt-4o",
                sse_chunks=["data: {}\n\n", "data: [DONE]\n\n"],
            )
            info_proc = subprocess.run(
                [sys.executable, "-B", "-X", "utf8", "-m", "toxillm", "cassette-info", str(cfile)],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(info_proc.returncode, 0, msg=info_proc.stdout + info_proc.stderr)
            self.assertIn("abc1234567890000", info_proc.stdout)
            self.assertIn("SSE(2)", info_proc.stdout)


if __name__ == "__main__":
    unittest.main()
