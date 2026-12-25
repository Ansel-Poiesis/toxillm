"""Unit tests for YAML scenario loading and deterministic seeded ChaosEngine."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from chaos_llm.models import ChaosScenario, FaultRule
from chaos_llm.scenario import ChaosEngine, MatchContext, load_scenario


class TestScenarioAndEngine(unittest.TestCase):
    def test_load_enterprise_smoke_yaml(self) -> None:
        yaml_path = (
            Path(__file__).resolve().parent.parent
            / "examples"
            / "scenarios"
            / "enterprise_smoke.yaml"
        )
        scenario = load_scenario(yaml_path)
        self.assertEqual(scenario.name, "enterprise-reimbursement-smoke")
        self.assertEqual(len(scenario.rules), 6)
        self.assertEqual(scenario.seed, 20260401)

    def test_reject_unknown_fault_type_in_yaml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.yaml"
            bad.write_text(
                "name: bad\nrules:\n  - id: r1\n    fault_type: non_existent_fault\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                load_scenario(bad)

    def test_deterministic_seed_reproducibility(self) -> None:
        scenario = ChaosScenario(
            name="prob-test",
            seed=1337,
            rules=[
                FaultRule(
                    id="r-prob",
                    fault_type="unit_scale_lie",
                    probability=0.5,
                    target_stage="llm_response",
                )
            ],
        )
        ctx = MatchContext(stage="llm_response", model="gpt-4o")
        e1 = ChaosEngine(scenario.model_copy(deep=True))
        e2 = ChaosEngine(scenario.model_copy(deep=True))

        seq1 = [len(e1.select_rules(ctx)) for _ in range(25)]
        seq2 = [len(e2.select_rules(ctx)) for _ in range(25)]
        self.assertEqual(seq1, seq2)
        self.assertIn(1, seq1)
        self.assertIn(0, seq1)

        # Reset restores exact sequence
        e1.reset()
        seq1_after_reset = [len(e1.select_rules(ctx)) for _ in range(25)]
        self.assertEqual(seq1, seq1_after_reset)

    def test_selector_matching_headers_model_tool_prompt(self) -> None:
        scenario = ChaosScenario(
            name="match-test",
            rules=[
                FaultRule(
                    id="r-strict",
                    fault_type="tool_arg_drop",
                    target_stage="llm_response",
                    match_model="gpt-4o",
                    match_header={"X-Env": "staging"},
                    match_tool="execute_payout",
                    match_prompt_contains="报销",
                )
            ],
        )
        engine = ChaosEngine(scenario)
        ok_ctx = MatchContext(
            stage="llm_response",
            model="gpt-4o-mini",
            headers={"x-env": "staging"},
            tool_name="execute_payout",
            prompt_text="请处理报销打款",
        )
        self.assertEqual(len(engine.select_rules(ok_ctx)), 1)

        bad_header_ctx = MatchContext(
            stage="llm_response",
            model="gpt-4o-mini",
            headers={"x-env": "prod"},
            tool_name="execute_payout",
            prompt_text="请处理报销打款",
        )
        self.assertEqual(len(engine.select_rules(bad_header_ctx)), 0)


if __name__ == "__main__":
    unittest.main()
