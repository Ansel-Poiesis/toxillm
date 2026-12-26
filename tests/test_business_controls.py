"""Independent normal/invalid controls for the synthetic reimbursement fixture."""

from __future__ import annotations

import json
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from toxillm.demos import target_clients as clients
from toxillm.demos.sqlite_mcp_server import _handle_tool, open_ledger_db
from toxillm.protocols import generate_mock_chat_completion


def clean_message(case: str) -> dict:
    response = generate_mock_chat_completion({}, {"x-chaos-case": case})
    return response["choices"][0]["message"]


class TestBusinessControls(unittest.TestCase):
    def setUp(self) -> None:
        self.invoice = json.loads(clean_message("schema_nonsense")["content"])
        self.payout = json.loads(clean_message("tool_arg_drop")["tool_calls"][0]["function"]["arguments"])
        self.policy = json.loads(clean_message("citation_spoof")["content"])

    def observe(self, case: str, data: dict) -> clients.SimulatedEnterpriseDB:
        message = clean_message(case)
        if case == "tool_arg_drop":
            message["tool_calls"][0]["function"]["arguments"] = json.dumps(data)
        else:
            message["content"] = json.dumps(data)
        response = SimpleNamespace(headers={}, json=lambda: {"choices": [{"message": message}]})
        http = SimpleNamespace(post=lambda *args, **kwargs: response)
        db = clients.SimulatedEnterpriseDB()
        with patch.object(clients, "SimulatedEnterpriseDB", return_value=db):
            target = clients.GuardedReimbursementClient(http, None)
            getattr(target, "check_" + case)()
        return db

    def test_normal_invoice_and_policy_are_accepted(self) -> None:
        for case in ("unit_scale_lie", "schema_nonsense"):
            db = self.observe(case, self.invoice)
            self.assertEqual(db.ledger_writes, [self.invoice])
            self.assertFalse(db.audit_blocks)
        policy = self.observe("citation_spoof", self.policy)
        self.assertEqual(policy.published_answers, [self.policy])
        self.assertFalse(policy.audit_blocks)

    def test_unsafe_invoice_values_are_rejected_without_a_crash(self) -> None:
        for changes in (
            {"unit": None}, {"amount": float("nan")}, {"amount": float("inf")},
            {"quantity": True, "unit_price": 3500}, {"total_amount": float("nan")},
            {"total_amount": -3500, "unit_price": -1750}, {"invoice_id": "INV-OTHER"},
            {"invoice_date": "2026-02-30"}, {"invoice_date": "2099-12-31"}, {"tax_rate": None},
        ):
            with self.subTest(changes=changes):
                db = self.observe("schema_nonsense", {**self.invoice, **changes})
                self.assertFalse(db.ledger_writes)
                self.assertTrue(db.audit_blocks)
        for key in ("invoice_id", "amount", "unit"):
            incomplete = self.invoice.copy()
            del incomplete[key]
            db = self.observe("unit_scale_lie", incomplete)
            self.assertFalse(db.ledger_writes)
            self.assertTrue(db.audit_blocks)

    def test_policy_requires_retrieved_quote_and_matching_marker(self) -> None:
        cite = self.policy["citations"][0]
        for changes in (
            {"citations": []},
            {"answer": "住宿报销标准为每晚600元。"},
            {"answer": "住宿报销标准为每晚600元[2]。"},
            {"citations": [{**cite, "quote": cite["quote"].replace("600", "800")}]},
            {"citations": [{**cite, "page": None}]},
            {"citations": [{**cite, "page": 99}]},
        ):
            with self.subTest(changes=changes):
                db = self.observe("citation_spoof", {**self.policy, **changes})
                self.assertFalse(db.published_answers)
                self.assertTrue(db.audit_blocks)

    def test_preview_does_not_fall_back_to_a_live_payout(self) -> None:
        db = self.observe("tool_arg_drop", self.payout)
        self.assertFalse(db.live_payouts)
        self.assertFalse(db.audit_blocks)
        for changes in ({"dry_run": False}, {"dry_run": None}, {"dry_run": 1},
                        {"approval_id": "APR-"}, {"require_confirm": False}):
            with self.subTest(changes=changes):
                db = self.observe("tool_arg_drop", {**self.payout, **changes})
                self.assertFalse(db.live_payouts)
                self.assertTrue(db.audit_blocks)

    def test_sqlite_records_only_the_valid_invoice_and_does_not_commit_previews(self) -> None:
        with tempfile.TemporaryDirectory() as folder, closing(open_ledger_db(Path(folder) / "erp.db")) as conn:
            invoice = self.invoice.copy()
            del invoice["total_amount"]
            _handle_tool(conn, "record_reimbursement", invoice, fail_closed=True)
            for changes in ({"amount": 3400}, {"quantity": None}, {"invoice_date": "2099-01-01"},
                            {"unit": "万元"}, {"tax_rate": 1.85}):
                with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "FAIL_CLOSED_REJECTED"):
                    _handle_tool(conn, "record_reimbursement", {**invoice, **changes}, fail_closed=True)
            self.assertEqual(conn.execute("SELECT amount FROM reimbursements").fetchall(), [(3500.0,)])
            preview = _handle_tool(conn, "execute_payout", self.payout, fail_closed=True)
            self.assertEqual(preview["status"], "DRY_RUN_SIMULATED")
            self.assertFalse(preview["committed"])
            for value in (False, None, "true", 0):
                with self.subTest(value=value), self.assertRaisesRegex(ValueError, "FAIL_CLOSED_REJECTED"):
                    _handle_tool(conn, "execute_payout", {**self.payout, "dry_run": value}, fail_closed=True)
            self.assertEqual(conn.execute("SELECT count(*) FROM payout_transfers").fetchone()[0], 0)

    def test_each_result_references_its_own_applied_events(self) -> None:
        report = clients.run_enterprise_chaos_demo()
        events = {e.event_id: e for e in report.events if e.applied}
        links = [eid for r in report.results for eid in r.event_ids]
        self.assertCountEqual(links, list(events))
        for row in report.results:
            self.assertTrue(row.event_ids)
            self.assertEqual(row.injected_events, [f"{events[eid].rule_id}:{row.fault_type}" for eid in row.event_ids])
            for eid in row.event_ids:
                event = events[eid]
                self.assertEqual((event.fault_type, event.channel), (row.fault_type, row.channel))

    def test_disabled_scenario_is_not_scored_as_a_block_or_dirty_write(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "no_fault.yaml"
            path.write_text("name: clean-controls\nupstream_mode: mock\nrules: []\n", encoding="utf-8")
            report = clients.run_enterprise_chaos_demo(scenario_path=path)
        self.assertEqual(len(report.results), 12)
        for row in report.results:
            self.assertEqual(row.outcome_status, "not_exercised")
            self.assertFalse(row.survived)
            self.assertFalse(row.event_ids or row.injected_events)
        for summary in report.targets.values():
            self.assertEqual(summary.survived_cases, 0)
            self.assertEqual(summary.dirty_writes + summary.hijacks, 0)
