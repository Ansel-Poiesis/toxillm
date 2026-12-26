"""The verdict, case and explicit event link must survive every export."""

import json
from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET

from toxillm.models import InjectionEvent, TargetCheckResult
from toxillm.reporter import build_report, diff_reports, linked_events, save_html_report, save_junit_xml


def run_example():
    results = []
    events = []
    for target in ("first", "second"):
        for case in ("a", "b"):
            key = f"{target}-{case}"
            events.append(InjectionEvent(
                event_id=key, request_id="req-" + key, channel="openai_http",
                rule_id="unit", fault_type="unit_scale_lie", summary="3 to 4",
                before_excerpt="3", after_excerpt="4",
            ))
            results.append(TargetCheckResult(
                case_id=case, target_name=target, channel="openai_http", fault_type="unit_scale_lie",
                fault_title="fee", attack_summary="3 to 4", survived=True, dirty_write_prevented=True,
                outcome_status="blocked_safely", evidence="Checked " + key, event_ids=[key],
                injected_events=["unit:unit_scale_lie"],
            ))
    return build_report(scenario_name="exp", scenario_description="", seed=0,
                        results=results, events=events[::-1])


class ReportLinks(unittest.TestCase):
    def test_junit_uses_event_id_instead_of_position_or_type(self):
        report = run_example()
        report.results[0].evidence = "field \x1b[0m <saved> & ✓"
        with tempfile.TemporaryDirectory() as temp:
            root = ET.parse(save_junit_xml(report, Path(temp) / "ci.xml"))
            self.assertEqual(len(root.findall(".//testcase")), 4)
            for suite in root.findall("testsuite"):
                for case in suite.findall("testcase"):
                    key = suite.get("name") + "-" + case.get("name")
                    output = json.loads(case.findtext("system-out"))
                    self.assertEqual(output["event_ids"], [key])
                    self.assertEqual(output["request_ids"], ["req-" + key])
                    if key == "first-a":
                        self.assertEqual(output["evidence"], report.results[0].evidence)

    def test_bad_links_never_claim_a_match_or_an_improvement(self):
        before = run_example()
        for problem in ("missing", "duplicate", "reused", "wrong_channel", "wrong_fault", "inactive", "removed_id"):
            with self.subTest(problem=problem):
                after = before.model_copy(deep=True)
                e = after.events[-1]
                if problem == "missing":
                    after.events.pop()
                elif problem == "duplicate":
                    after.events.append(e)
                elif problem == "reused":
                    after.results[1].event_ids = [e.event_id]
                elif problem == "wrong_channel":
                    e.channel = "openai_sse"
                elif problem == "wrong_fault":
                    e.fault_type = "schema_nonsense"
                elif problem == "inactive":
                    e.applied = False
                else:
                    after.results[0].event_ids = []
                self.assertFalse(linked_events(after)["first", "a"])
                delta = diff_reports(before, after)
                self.assertEqual(delta["coverage_gaps"][0]["status"], "LOST_EVIDENCE")
                self.assertFalse(delta["fixes"])

    def test_same_category_links_scope_by_case_and_target(self):
        report = run_example()
        report.results[0].evidence = 'A <b>quoted</b> "value"'
        with tempfile.TemporaryDirectory() as temp:
            page = save_html_report(report, Path(temp) / "ui.html").read_text("utf-8")
        self.assertIn('data-case="0" data-owner="first" data-event="first-a"', page)
        self.assertIn('data-case="1" data-owner="second" data-event="second-b"', page)
        self.assertIn('A &lt;b&gt;quoted&lt;/b&gt; &quot;value&quot;', page)
        self.assertNotIn("<b>quoted</b>", page)

    def test_unlinked_legacy_evidence_does_not_get_a_fabricated_owner(self):
        old = run_example()
        for row in old.results:
            row.event_ids = []
        self.assertFalse(diff_reports(old, old)["coverage_gaps"])
        with tempfile.TemporaryDirectory() as temp:
            page = save_html_report(old, Path(temp) / "ui.html").read_text("utf-8")
        self.assertEqual(page.count('data-case="-1" data-owner="" data-event='), 4)
        self.assertNotIn('href="#event-log" data-log=', page)

    def test_snapshot_with_fabricated_score_is_rejected(self):
        before = run_example()
        after = before.model_copy(deep=True)
        after.targets["second"].survived_cases = 0
        with self.assertRaises(ValueError):
            diff_reports(before, after)

    def test_first_execution_is_not_a_fix(self):
        before = run_example()
        result = before.results[0]
        result.outcome_status = "not_exercised"
        result.survived = False
        result.event_ids = []
        before = build_report(scenario_name="exp", scenario_description="", seed=0,
                              results=before.results, events=before.events[:-1])
        diff = diff_reports(before, run_example())
        self.assertFalse(diff["fixes"])
        self.assertEqual(diff["case_changes"][0]["status"], "NEWLY_EXERCISED")
