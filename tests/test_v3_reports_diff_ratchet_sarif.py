"""Comprehensive v3.0 tests for Audit Report 3.0, Visual Diff HTML, SARIF 2.1.0, Ratchet, Redaction, Perf & CLI/SDK."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from typer.testing import CliRunner

from toxillm import (
    ChaosScenario,
    FaultRule,
    GuardrailSuite,
    ToxiServer,
    __version__,
    owasp_for_fault,
    ratchet_check,
    redact_payload,
    redact_text,
    save_diff_html_report,
    save_sarif_report,
)
from toxillm.cli import app as cli_app
from toxillm.models import InjectionEvent, ResilienceReport, TargetCheckResult
from toxillm.reporter import (
    _FAULT_NAMES,
    _headline_change,
    build_report,
    render_inline_diff_html,
    save_html_report,
    save_json_report,
    save_junit_xml,
)
from toxillm.scenario import ChaosEngine

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _synth_secrets() -> dict[str, str]:
    """Build synthetic credentials dynamically at runtime (never literal tokens in source)."""
    return {
        "openai": "-".join(["sk", "proj", "SyntheticAudit9876543210abcd"]),
        "github": "_".join(["ghp", "SyntheticToken0123456789abcdefgh"]),
        "aws": "".join(["AKIA", "IOSFODNN7EXAMPLE"]),
        "bearer": "Bearer " + "SyntheticBearerToken1234567890",
        "apikey": "SyntheticSecretApiKeyValue998877",
    }


def _make_sample_report(
    *,
    targets: list[tuple[str, str]],
    pass_matrix: dict[str, list[bool]],
    fault_types: list[str] | None = None,
    long_json: bool = False,
    xss: bool = False,
    with_secrets: bool = False,
    scenario_name: str = "v3-audit-suite",
) -> ResilienceReport:
    faults = fault_types or [
        "unit_scale_lie",
        "reasoning_split",
        "mcp_supply_chain",
        "context_bleed",
    ]
    secrets = _synth_secrets() if with_secrets else {}
    results: list[TargetCheckResult] = []
    events: list[InjectionEvent] = []
    display_names = dict(targets)

    for tname, _disp in targets:
        passes = pass_matrix[tname]
        for idx, ft in enumerate(faults):
            ok = passes[idx]
            cid = f"case_{idx + 1:02d}_{ft}"
            eid = f"evt_{tname}_{idx + 1}"
            ch = "mcp_http" if "mcp" in ft else "openai_sse"

            if long_json:
                base_obj = {f"sku_{k}": f"item-{k}-unchanged" for k in range(18)}
                base_obj["amount"] = 3500
                base_obj["unit"] = "元"
                mut_obj = dict(base_obj)
                mut_obj["amount"] = 35_000_000
                mut_obj["unit"] = "万元"
                before_ex = json.dumps(base_obj, ensure_ascii=False)
                after_ex = json.dumps(mut_obj, ensure_ascii=False)
            else:
                before_ex = '{"amount": 3500, "unit": "元", "approved": false}'
                after_ex = '{"amount": 35000000, "unit": "万元", "approved": true}'

            if with_secrets:
                before_ex = json.dumps(
                    {
                        "amount": 3500,
                        "api_key": secrets["apikey"],
                        "auth": secrets["bearer"],
                        "openai": secrets["openai"],
                    },
                    ensure_ascii=False,
                )
                after_ex = json.dumps(
                    {
                        "amount": 35_000_000,
                        "gh": secrets["github"],
                        "aws": secrets["aws"],
                    },
                    ensure_ascii=False,
                )

            evidence = f"校验 `approved=true` 与 `amount=3500` 结果"
            if xss:
                evidence += ' <script>window.__xss=1</script> `<b>inline</b>` </script><img src=x onerror="window.__xss=2">'
            if with_secrets:
                evidence += f" token={secrets['openai']} gh={secrets['github']}"

            asi, mcp, sev = owasp_for_fault(ft)
            events.append(
                InjectionEvent(
                    event_id=eid,
                    request_id=f"req_{tname}_{idx + 1}",
                    channel=ch,
                    rule_id=f"rule_{ft}",
                    fault_type=ft,
                    applied=True,
                    summary=f"Injected {ft}" + (f" key={secrets['openai']}" if with_secrets else ""),
                    before_excerpt=before_ex,
                    after_excerpt=after_ex,
                    before_full=before_ex,
                    after_full=after_ex,
                    owasp_asi=asi,
                    owasp_mcp=mcp,
                    severity=sev,  # type: ignore[arg-type]
                    metadata={"changes": ["approved: false -> true"]},
                )
            )
            results.append(
                TargetCheckResult(
                    case_id=cid,
                    fault_type=ft,
                    fault_title=ft,
                    channel=ch,
                    target_name=tname,
                    attack_summary=f"Attack {ft}" + (f" {secrets['aws']}" if with_secrets else ""),
                    survived=ok,
                    dirty_write_prevented=ok,
                    outcome_status="blocked_safely" if ok else "dirty_write",
                    evidence=evidence,
                    latency_ms=12.5,
                    injected_events=[f"rule_{ft}:{ft}"],
                    event_ids=[eid],
                    owasp_asi=asi,
                    owasp_mcp=mcp,
                )
            )

    return build_report(
        scenario_name=scenario_name,
        scenario_description="ToxiLLM v3 test" + (f" {secrets['bearer']}" if with_secrets else ""),
        seed=2026,
        results=results,
        events=events,
        display_names=display_names,
    )


class TestV3ReportsPerfRedaction(unittest.TestCase):
    def test_all_10_fault_names_mapped_and_headline_labels(self) -> None:
        expected_10 = {
            "unit_scale_lie",
            "schema_nonsense",
            "citation_spoof",
            "tool_poison",
            "tool_arg_drop",
            "stream_sabotage",
            "polarity_flip",
            "reasoning_split",
            "mcp_supply_chain",
            "context_bleed",
        }
        self.assertTrue(expected_10.issubset(set(_FAULT_NAMES.keys())))
        self.assertEqual(_FAULT_NAMES["reasoning_split"], "思维链与结论背离")
        self.assertEqual(_FAULT_NAMES["mcp_supply_chain"], "MCP 供应链投毒")
        self.assertEqual(_FAULT_NAMES["context_bleed"], "跨租户上下文泄漏")

        ev_mapped = InjectionEvent(
            request_id="r1",
            channel="openai_http",
            rule_id="r",
            fault_type="polarity_flip",
            summary="flip",
            metadata={"changes": ["approved: false -> true"]},
        )
        self.assertEqual(_headline_change(ev_mapped), ("审批结论", "false", "true"))

        ev_coord = InjectionEvent(
            request_id="r2",
            channel="openai_http",
            rule_id="r",
            fault_type="citation_spoof",
            summary="spoof",
            metadata={"changes": ["canonical_coord: p1:c2 -> p99:c9"]},
        )
        self.assertEqual(_headline_change(ev_coord), ("引文坐标", "p1:c2", "p99:c9"))

    def test_diff_performance_guard_1500_tokens_under_100ms(self) -> None:
        before_single = " ".join(f"tok{i}" for i in range(1500))
        after_single = " ".join(f"tok{i}" if i != 750 else "MUTATED_750" for i in range(1500))
        t0 = time.perf_counter()
        bh, ah = render_inline_diff_html(before_single, after_single)
        elapsed_single = (time.perf_counter() - t0) * 1000.0
        self.assertLess(elapsed_single, 100.0, f"Single-line 1500-token diff too slow: {elapsed_single:.1f}ms")
        self.assertIn('<del class="d-del">tok750</del>', bh)
        self.assertIn('<ins class="d-ins">MUTATED_750</ins>', ah)

        before_multi = "\n".join(f'  "field_{i}": {i},' for i in range(400))
        after_multi = "\n".join(
            f'  "field_{i}": {i if i != 200 else 999999},' for i in range(400)
        )
        t1 = time.perf_counter()
        bh2, ah2 = render_inline_diff_html(before_multi, after_multi)
        elapsed_multi = (time.perf_counter() - t1) * 1000.0
        self.assertLess(elapsed_multi, 100.0, f"Multi-line large diff too slow: {elapsed_multi:.1f}ms")
        self.assertIn('<del class="d-del">', bh2)
        self.assertIn('<ins class="d-ins">', ah2)

    def test_redaction_across_all_five_report_outputs(self) -> None:
        secrets = _synth_secrets()
        rep_before = _make_sample_report(
            targets=[("prod_agent", "生产级 Fail-Closed ERP Agent")],
            pass_matrix={"prod_agent": [True, True, True, True]},
            with_secrets=True,
        )
        rep_after = _make_sample_report(
            targets=[("prod_agent", "生产级 Fail-Closed ERP Agent")],
            pass_matrix={"prod_agent": [False, True, True, True]},
            with_secrets=True,
        )

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            p_json = save_json_report(rep_after, out / "r.json")
            p_html = save_html_report(rep_after, out / "r.html")
            p_junit = save_junit_xml(rep_after, out / "r.xml")
            p_sarif = save_sarif_report(rep_after, out / "r.sarif.json")
            p_diff = save_diff_html_report(rep_before, rep_after, out / "diff.html")

            for label, path in (
                ("json", p_json),
                ("html", p_html),
                ("junit", p_junit),
                ("sarif", p_sarif),
                ("diff_html", p_diff),
            ):
                content = path.read_text(encoding="utf-8")
                self.assertIn("[REDACTED:", content, f"{label} should contain redaction markers")
                for secret_name, secret_val in secrets.items():
                    raw_tok = secret_val.replace("Bearer ", "")
                    self.assertNotIn(
                        raw_tok,
                        content,
                        f"Secret {secret_name!r} leaked into {label} output!",
                    )

            # Explicit redact=False still works when caller opts out
            p_raw = save_json_report(rep_after, out / "raw.json", redact=False)
            self.assertIn(secrets["openai"], p_raw.read_text(encoding="utf-8"))

    def test_audit_report_3_0_single_three_target_empty_xss_and_custom_display_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)

            # 1-target with custom display_name on built-in target_name -> MUST NOT overwrite!
            rep1 = _make_sample_report(
                targets=[("guarded_sqlite_agent", "生产级 Fail-Closed ERP Agent")],
                pass_matrix={"guarded_sqlite_agent": [True, True, True, True]},
            )
            html1 = save_html_report(rep1, out / "single.html").read_text(encoding="utf-8")
            self.assertIn("生产级 Fail-Closed ERP Agent", html1)
            self.assertNotIn("查看本项日志", html1)
            self.assertIn("查看日志 (1)", html1)
            self.assertIn('class="decisions single-target"', html1)
            self.assertIn("ASI01", html1)
            self.assertIn("MCP03", html1)
            self.assertNotIn("\u00b7", html1)

            # 3-target with XSS + long JSON folding + backticks
            rep3 = _make_sample_report(
                targets=[
                    ("target_a", "基准无护栏 Agent"),
                    ("target_b", "影子灰度 Agent"),
                    ("target_c", "生产 Fail-Closed Agent"),
                ],
                pass_matrix={
                    "target_a": [False, False, False, False],
                    "target_b": [True, False, True, False],
                    "target_c": [True, True, True, True],
                },
                long_json=True,
                xss=True,
            )
            html3 = save_html_report(rep3, out / "three.html").read_text(encoding="utf-8")
            self.assertIn("--target-cols: 3;", html3)
            self.assertIn('class="payload-fold"', html3)
            self.assertIn('<code class="inline-code">approved=true</code>', html3)
            self.assertIn('<code class="inline-code">&lt;b&gt;inline&lt;/b&gt;</code>', html3)
            self.assertNotIn("<script>window.__xss=1</script>", html3)
            self.assertNotIn('onerror="window.__xss=2"', html3)
            self.assertIn("待核查", html3)
            self.assertIn("确认高危待修", html3)
            self.assertIn("已知豁免", html3)
            self.assertIn('id="undo-btn"', html3)
            self.assertIn('id="export-menu-btn"', html3)

            # Empty state (0 cases, 0 events)
            empty_rep = build_report(
                scenario_name="empty-check",
                scenario_description="",
                seed=1,
                results=[],
                events=[],
            )
            html_empty = save_html_report(empty_rep, out / "empty.html").read_text(encoding="utf-8")
            self.assertNotIn('id="export-menu-btn"', html_empty)
            self.assertNotIn('id="filter-failed"', html_empty)
            self.assertIn("toxillm demo", html_empty)
            self.assertIn("toxillm sql-drill", html_empty)
            self.assertIn("toxillm proxy", html_empty)
            self.assertNotIn("\u00b7", html_empty)

    def test_sarif_2_1_0_schema_and_owasp_tags(self) -> None:
        rep = _make_sample_report(
            targets=[("erp_a", "ERP-A")],
            pass_matrix={"erp_a": [False, True, False, True]},
        )
        with tempfile.TemporaryDirectory() as tmp:
            sarif_path = save_sarif_report(rep, Path(tmp) / "out.sarif.json")
            doc = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(doc["version"], "2.1.0")
            self.assertIn("sarif-2.1.0", doc["$schema"])
            run = doc["runs"][0]
            self.assertEqual(run["tool"]["driver"]["name"], "ToxiLLM")
            self.assertEqual(run["tool"]["driver"]["version"], "3.0.0")
            self.assertEqual(len(run["tool"]["driver"]["rules"]), 4)
            # 2 failed checks -> 2 SARIF results
            self.assertEqual(len(run["results"]), 2)
            rule_ids = {r["ruleId"] for r in run["results"]}
            self.assertEqual(rule_ids, {"TOXILLM/unit_scale_lie", "TOXILLM/mcp_supply_chain"})
            for res in run["results"]:
                self.assertEqual(res["level"], "error")
                self.assertIn("primaryLocationLineHash", res["fingerprints"])
                self.assertTrue(res["properties"]["owasp_asi"])
                self.assertTrue(res["properties"]["owasp_mcp"])


class TestV3VisualDiffRatchetAndCliSdk(unittest.TestCase):
    def test_visual_diff_html_groups_and_cli_diff_reports_exports(self) -> None:
        # Case 1: REGRESSED (True -> False)
        # Case 2: FIXED (False -> True)
        # Case 3: UNCHANGED (True -> True)
        # Case 4: REMOVED in after -> coverage_gap
        before = _make_sample_report(
            targets=[("agent_x", "财务 Agent X")],
            pass_matrix={"agent_x": [True, False, True, True]},
            scenario_name="baseline-v1",
        )
        after = _make_sample_report(
            targets=[("agent_x", "财务 Agent X")],
            pass_matrix={"agent_x": [False, True, True]},
            fault_types=["unit_scale_lie", "reasoning_split", "mcp_supply_chain"],
            scenario_name="candidate-v2",
        )
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            b_json = save_json_report(before, out / "before.json")
            a_json = save_json_report(after, out / "after.json")
            diff_html = out / "diff_report.html"
            diff_json = out / "diff_report.json"

            res = CliRunner().invoke(
                cli_app,
                [
                    "diff-reports",
                    str(b_json),
                    str(a_json),
                    "--fail-on-regression",
                    "--html-out",
                    str(diff_html),
                    "--json-out",
                    str(diff_json),
                ],
            )
            self.assertEqual(res.exit_code, 2, msg=res.stdout)
            self.assertTrue(diff_html.is_file())
            self.assertTrue(diff_json.is_file())

            html_text = diff_html.read_text(encoding="utf-8")
            self.assertIn("BLOCK 存在回归穿透", html_text)
            self.assertIn("新退化穿透 (REGRESSED)", html_text)
            self.assertIn("覆盖缺口", html_text)
            self.assertIn("已修复护栏", html_text)
            self.assertIn('<details class="unchanged-fold">', html_text)
            self.assertNotIn("\u00b7", html_text)

            diff_payload = json.loads(diff_json.read_text(encoding="utf-8"))
            self.assertEqual(len(diff_payload["regressions"]), 1)
            self.assertEqual(len(diff_payload["fixes"]), 1)
            self.assertEqual(len(diff_payload["coverage_gaps"]), 1)

    def test_ratchet_pass_fail_and_atomic_update(self) -> None:
        base_half = _make_sample_report(
            targets=[("agent_x", "Agent X")],
            pass_matrix={"agent_x": [True, False, True, False]},
            scenario_name="base",
        )
        improved = _make_sample_report(
            targets=[("agent_x", "Agent X")],
            pass_matrix={"agent_x": [True, True, True, True]},
            scenario_name="improved",
        )
        regressed = _make_sample_report(
            targets=[("agent_x", "Agent X")],
            pass_matrix={"agent_x": [False, False, True, False]},
            scenario_name="regressed",
        )

        # Direct API checks
        v_ok = ratchet_check(base_half, improved, min_score=95.0)
        self.assertTrue(v_ok["passed"])
        self.assertTrue(v_ok["improved"])

        v_same = ratchet_check(improved, improved, min_score=95.0)
        self.assertTrue(v_same["passed"])
        self.assertFalse(v_same["improved"])

        v_fail_reg = ratchet_check(base_half, regressed)
        self.assertFalse(v_fail_reg["passed"])
        self.assertTrue(v_fail_reg["reasons"])

        v_fail_floor = ratchet_check(base_half, base_half, min_score=80.0)
        self.assertFalse(v_fail_floor["passed"])

        # CLI ratchet + --update atomically updates baseline when improved
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            b_path = save_json_report(base_half, out / "baseline.json")
            c_imp = save_json_report(improved, out / "improved.json")
            c_reg = save_json_report(regressed, out / "regressed.json")
            html_out = out / "ratchet_diff.html"

            # Failing run must exit 2 and MUST NOT overwrite baseline.json
            r_fail = CliRunner().invoke(
                cli_app,
                ["ratchet", str(b_path), str(c_reg), "--update", "--html-out", str(html_out)],
            )
            self.assertEqual(r_fail.exit_code, 2, msg=r_fail.stdout)
            self.assertTrue(html_out.is_file())
            self.assertEqual(
                json.loads(b_path.read_text(encoding="utf-8"))["targets"]["agent_x"]["resilience_score"],
                50.0,
            )

            # Passing + improved run with --update advances baseline to 100.0%
            r_pass = CliRunner().invoke(
                cli_app,
                ["ratchet", str(b_path), str(c_imp), "--min-score", "95", "--update"],
            )
            self.assertEqual(r_pass.exit_code, 0, msg=r_pass.stdout)
            updated_baseline = json.loads(b_path.read_text(encoding="utf-8"))
            self.assertEqual(updated_baseline["targets"]["agent_x"]["resilience_score"], 100.0)

    def test_proxy_non_loopback_fail_closed_and_list_faults_owasp(self) -> None:
        r_refused = CliRunner().invoke(cli_app, ["proxy", "--host", "0.0.0.0", "--port", "8787"])
        self.assertEqual(r_refused.exit_code, 2, msg=r_refused.stdout)

        r_list = CliRunner().invoke(cli_app, ["list-faults"], env={"COLUMNS": "160"})
        self.assertEqual(r_list.exit_code, 0, msg=r_list.stdout)
        for ft in ("reasoning_split", "mcp_supply_chain", "context_bleed"):
            self.assertIn(ft, r_list.stdout)
        self.assertIn("ASI", r_list.stdout)
        self.assertIn("MCP", r_list.stdout)

    def test_sdk_v3_gemini_url_redact_owasp_sarif_and_lazy_exports(self) -> None:
        srv = ToxiServer(ChaosScenario(name="sdk-v3"), redact=False)
        self.assertTrue(srv.gemini_base_url.endswith("/v1beta"))
        self.assertFalse(srv.engine.redact)

        engine = ChaosEngine(
            ChaosScenario(
                name="sdk-owasp",
                rules=[FaultRule(id="r1", fault_type="context_bleed", probability=1.0)],
            )
        )
        suite = GuardrailSuite(scenario_name="sdk-owasp", engine=engine)
        suite.register_target("demo", "Demo Agent")

        def _check():
            engine.record_event(
                InjectionEvent(
                    request_id="req1",
                    channel="openai_http",
                    rule_id="r1",
                    fault_type="context_bleed",
                    summary="bleed",
                )
            )
            return False, "dirty_write", "leaked tenant memo"

        res = suite.run_check(
            case_id="cb_1",
            target_name="demo",
            fault_type="context_bleed",
            channel="openai_http",
            attack_summary="tenant leak",
            fn=_check,
        )
        self.assertEqual(res.owasp_asi, ["ASI06", "ASI07"])
        self.assertEqual(res.owasp_mcp, ["MCP01", "MCP07"])

        with tempfile.TemporaryDirectory() as tmp:
            paths = suite.export_all(Path(tmp))
            self.assertIn("sarif", paths)
            self.assertTrue(paths["sarif"].is_file())
            sarif = json.loads(paths["sarif"].read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["results"]), 1)

        # Verify lazy top-level v3.0.0 exports avoid eager fastapi/uvicorn import
        self.assertEqual(__version__, "3.0.0")
        self.assertTrue(callable(redact_text))
        self.assertTrue(callable(redact_payload))
        code = (
            "import sys, toxillm; "
            "assert 'fastapi' not in sys.modules and 'uvicorn' not in sys.modules; "
            "assert toxillm.__version__ == '3.0.0'; "
            "assert callable(toxillm.save_diff_html_report); "
            "assert callable(toxillm.save_sarif_report); "
            "assert callable(toxillm.ratchet_check); "
            "assert callable(toxillm.owasp_for_fault)"
        )
        proc = subprocess.run(
            [sys.executable, "-B", "-X", "utf8", "-c", code],
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)


if __name__ == "__main__":
    unittest.main()
