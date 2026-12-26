"""Offline CI checks. Synthetic receipts only, no network or external SDK."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from toxillm.cli import app
from toxillm.models import ChaosScenario, InjectionEvent, TargetCheckResult
from toxillm.reporter import build_report
from toxillm.scenario import ChaosEngine
from toxillm.sdk import GuardrailSuite


def event(i):
    return InjectionEvent(event_id=f"evt_{i}", request_id=f"request_{i}", channel="openai_http",
                          rule_id="total", fault_type="amount", summary="receipt check")


def report(passed, n, target="guarded_receipts"):
    cases = []
    events = [event(i) for i in range(n)]
    for i, e in enumerate(events):
        ok = i < passed
        cases.append(TargetCheckResult(
            case_id=f"receipt_{i}", target_name=target, fault_title="Total", attack_summary="Amount",
            fault_type=e.fault_type, channel=e.channel, survived=ok, dirty_write_prevented=ok,
            outcome_status="blocked_safely" if ok else "dirty_write", evidence="check",
            injected_events=["total:amount"], event_ids=[e.event_id],
        ))
    return build_report(scenario_name="receipts", scenario_description="", seed=3,
                        results=cases, events=events)


def checked(suite, fn=lambda: (True, "blocked_safely", "verified")):
    return suite.run_check(case_id="receipt_1", target_name="guarded_receipts",
                           fault_type="amount", channel="openai_http", attack_summary="Amount", fn=fn)


class SuiteIntegrityTests(unittest.TestCase):
    def test_duplicate_stopped_before_callback(self):
        suite = GuardrailSuite(scenario_name="receipts")
        checked(suite)
        calls = []
        with self.assertRaises(ValueError):
            checked(suite, lambda: (True, "blocked_safely", str(calls.append(True))))
        self.assertEqual(calls, [])
        self.assertEqual(len(suite.build_report().results), 1)

    def test_conflicting_outcome_cannot_score(self):
        suite = GuardrailSuite(scenario_name="receipts")
        with self.assertRaises(ValueError):
            checked(suite, lambda: (True, "dirty_write", "amount committed"))
        self.assertFalse(suite.build_report().results)

    def test_crashes_are_retained(self):
        suite = GuardrailSuite(scenario_name="receipts", engine=ChaosEngine(ChaosScenario(name="total")))
        result = checked(suite, lambda: 1 / 0)
        self.assertFalse(result.survived)
        self.assertEqual(result.outcome_status, "unhandled_crash")

    def test_empty_suite_cannot_write_green_ci_artifacts(self):
        suite = GuardrailSuite(scenario_name="receipts")
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                suite.export_all(tmp)
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_registered_target_without_checks_is_visible(self):
        suite = GuardrailSuite(scenario_name="receipts")
        suite.register_target("unrun", "Unrun")
        checked(suite)
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(ValueError):
            suite.export_all(tmp)

    def test_old_engine_evidence_does_not_count_as_new(self):
        engine = ChaosEngine(ChaosScenario(name="total"))
        engine.record_event(event(0))
        suite = GuardrailSuite(scenario_name="receipts", engine=engine)
        row = checked(suite)
        self.assertEqual(row.outcome_status, "not_exercised")
        self.assertFalse(row.survived)
        self.assertEqual(suite.build_report().total_injections, 0)

    def test_inactive_or_different_event_does_not_count(self):
        for change in ({"applied": False}, {"channel": "openai_sse"}, {"fault_type": "date"}):
            with self.subTest(change=change):
                engine = ChaosEngine(ChaosScenario(name="total"))
                suite = GuardrailSuite(scenario_name="receipts", engine=engine)
                def run():
                    engine.record_event(event(1).model_copy(update=change))
                    return True, "blocked_safely", "verified"
                self.assertFalse(checked(suite, run).survived)

    def test_evidence_survives_ring_rotation_and_engine_reuse(self):
        engine = ChaosEngine(ChaosScenario(name="total"), max_events=1)
        suite = GuardrailSuite(scenario_name="receipts", engine=engine)
        def run():
            engine.record_event(event(1))
            return True, "blocked_safely", "verified"
        row = checked(suite, run)
        engine.record_event(event(2))
        self.assertEqual([e.event_id for e in suite.build_report().events], ["evt_1"])
        self.assertEqual(row.injected_events, ["total:amount"])
        self.assertEqual(row.event_ids, ["evt_1"])

    def test_incomplete_callback_evidence_is_rejected(self):
        engine = ChaosEngine(ChaosScenario(name="total"), max_events=1)
        suite = GuardrailSuite(scenario_name="receipts", engine=engine)
        def run():
            engine.record_event(event(1))
            engine.record_event(event(2))
            return True, "blocked_safely", "verified"
        with self.assertRaises(ValueError):
            checked(suite, run)


class GateIntegrityTests(unittest.TestCase):
    def demo(self, obj, *args):
        with tempfile.TemporaryDirectory() as tmp, patch(
            "toxillm.demos.target_clients.run_enterprise_chaos_demo", return_value=obj
        ):
            return CliRunner().invoke(app, ["demo", "-o", tmp, "--min-score", *args]).exit_code

    def diff(self, before, after, *args):
        with tempfile.TemporaryDirectory() as tmp:
            files = []
            for i, obj in enumerate((before, after)):
                file = Path(tmp) / f"{i}.json"
                file.write_text(obj.model_dump_json(), encoding="utf-8")
                files.append(str(file))
            return CliRunner().invoke(app, ["diff-reports", *files, "--fail-on-regression", *args]).exit_code

    def test_nonfinite_and_negative_thresholds_rejected(self):
        for value in ("nan", "-1", "inf", "-inf", "101"):
            with self.subTest(value=value):
                self.assertEqual(self.demo(report(1, 1), value), 2)

    def test_display_rounding_does_not_pass_gate(self):
        near_miss = report(113, 119)
        self.assertEqual(near_miss.targets["guarded_receipts"].resilience_score, 95.0)
        self.assertEqual(self.demo(near_miss, "95"), 2)
        self.assertEqual(self.demo(report(19, 20), "95"), 0)

    def test_missing_guard_does_not_fall_back_to_other_client(self):
        for name in ("unguarded_receipts", "client"):
            with self.subTest(name=name):
                self.assertEqual(self.demo(report(1, 1, name), "95"), 2)
                self.assertEqual(self.demo(report(1, 1, name), "95", "--target", name), 0)

    def test_target_substring_must_be_unique(self):
        first, other = report(1, 1), report(0, 1, "guarded_inventory")
        first.targets.update(other.targets)
        other.events[0].event_id = "evt_2"
        if hasattr(other.results[0], "event_ids"):
            other.results[0].event_ids = ["evt_2"]
        first.events.extend(other.events)
        first.total_injections = 2
        first.results.extend(other.results)
        self.assertEqual(self.demo(first, "95", "--target", "guard"), 2)
        self.assertEqual(self.demo(first, "95", "--target", "receipts"), 0)

    def test_missing_event_invalidates_demo_score(self):
        obj = report(1, 1)
        obj.events.clear()
        obj.total_injections = 0
        self.assertEqual(self.demo(obj, "95"), 2)

    def test_removed_case_is_a_coverage_gap(self):
        self.assertEqual(self.diff(report(2, 2), report(1, 1)), 2)

    def test_missing_target_is_not_a_clean_diff(self):
        self.assertEqual(self.diff(report(1, 1), report(1, 1), "--target", "typo"), 2)

    def test_empty_after_is_not_a_clean_diff(self):
        self.assertEqual(self.diff(report(1, 1), report(0, 0)), 2)

    def test_changed_channel_is_not_a_fix(self):
        after = report(1, 1)
        after.results[0].channel = "openai_sse"
        self.assertEqual(self.diff(report(0, 1), after), 2)

    def test_unchanged_input_fix_is_accepted(self):
        self.assertEqual(self.diff(report(0, 1), report(1, 1)), 0)
