"""Shared SQL-drill event log boundaries, using an inert append-only receipt log."""

from io import BytesIO
import json
from pathlib import Path
import tempfile
import unittest

from toxillm.models import ChaosScenario, InjectionEvent
from toxillm.reporter import linked_events
from toxillm.scenario import ChaosEngine
from toxillm.sdk import GuardrailSuite


def line(i, **changes):
    data = InjectionEvent(
        event_id=f"event_{i}", request_id=f"request_{i}", channel="mcp_jsonrpc",
        rule_id="receipt", fault_type="amount", summary="Bookshop receipt",
    ).model_dump()
    data.update(changes)
    return (json.dumps(data) + "\n").encode("utf-8")


def check(suite, reader, append, target="guarded"):
    def run():
        append()
        return True, "blocked_safely", "checked"

    return suite.run_check(
        case_id="receipt", fault_type="amount", channel="mcp_jsonrpc",
        target_name=target, attack_summary="Amount check", fn=run, external_events=reader,
    )


class StdioEvidenceTests(unittest.TestCase):
    def test_shared_log_captures_only_current_applied_matching_event(self):
        suite = GuardrailSuite(scenario_name="receipts", engine=ChaosEngine(ChaosScenario(name="total")))
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "events.jsonl"
            log.write_bytes(line(0))
            def write(*records):
                with log.open("ab") as writer:
                    writer.writelines(records)

            with log.open("rb") as reader:
                first = check(suite, reader, lambda: write(line(1), line(2, applied=False)), "baseline")
                write(line(3))
                second = check(suite, reader, lambda: write(line(4, channel="openai_http"), line(5)))
                self.assertFalse(reader.closed)
            self.assertEqual(first.event_ids, ["event_1"])
            self.assertEqual(second.event_ids, ["event_5"])
            events = linked_events(suite.build_report())
            self.assertEqual(events[("baseline", "receipt")][0].request_id, "request_1")
            self.assertEqual(events[("guarded", "receipt")][0].request_id, "request_5")

    def test_no_matching_external_event_never_uses_local_or_stale_event(self):
        for data in (b"", line(2, applied=False), line(2, fault_type="date")):
            with self.subTest(data=data):
                engine = ChaosEngine(ChaosScenario(name="total"))
                suite = GuardrailSuite(scenario_name="receipts", engine=engine)
                with BytesIO(line(1)) as reader:
                    def append():
                        reader.write(data)
                        engine.record_event(InjectionEvent.model_validate_json(line(3)))

                    result = check(suite, reader, append)
                    self.assertFalse(result.survived)
                    self.assertEqual(result.outcome_status, "not_exercised")
                    self.assertEqual(result.event_ids, [])

    def test_missing_persisted_id_cannot_be_replaced_by_a_generated_default(self):
        suite = GuardrailSuite(scenario_name="receipts")
        data = json.loads(line(0))
        del data["event_id"]
        with BytesIO() as reader, self.assertRaisesRegex(ValueError, "Incomplete external event"):
            check(suite, reader, lambda: reader.write(json.dumps(data).encode("utf-8")))
        self.assertFalse(suite.build_report().results)

    def test_no_stdio_exception_for_local_engine(self):
        suite = GuardrailSuite(scenario_name="receipts", engine=ChaosEngine(ChaosScenario(name="total")))
        self.assertEqual(check(suite, None, lambda: None).outcome_status, "not_exercised")
