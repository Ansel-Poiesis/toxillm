"""Round 3 surgical regression tests for redaction, ratchet ADDED_FAIL, SARIF physicalLocation, and UI/export hardening."""

from __future__ import annotations

import ast
import json
import os
import re
import tempfile
import time
import unittest
from pathlib import Path

from toxillm import (
    ChaosScenario,
    FaultRule,
    ToxiServer,
    owasp_for_fault,
    ratchet_check,
    save_diff_html_report,
    save_sarif_report,
)
from toxillm.models import InjectionEvent, ResilienceReport, TargetCheckResult
from toxillm.reporter import (
    build_report,
    save_html_report,
    save_json_report,
    save_junit_xml,
)

try:
    from playwright.sync_api import sync_playwright

    _HAS_PLAYWRIGHT = True
except Exception:  # pragma: no cover - optional in minimal CI
    _HAS_PLAYWRIGHT = False


def _launch_browser(pw):
    try:
        return pw.chromium.launch(channel="chrome", headless=True)
    except Exception:
        return pw.chromium.launch(headless=True)


def _maybe_shot(page, filename: str, *, full_page: bool = True) -> None:
    shot_dir = os.environ.get("TOXILLM_R3_SHOT_DIR", "").strip()
    if not shot_dir:
        return
    out_dir = Path(shot_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(out_dir / filename), full_page=full_page)


def _synth_r3_secrets() -> dict[str, str]:
    """Dynamically construct synthetic secrets (never raw credential literals in source)."""
    return {
        "scenario_openai": "-".join(["sk", "proj", "R3ScenarioSecret9988776655abcd"]),
        "display_github": "_".join(["ghp", "R3DisplayNameToken1122334455abcdef"]),
        "display_aws": "".join(["AKIA", "IOSFODNN7EXAMPLE"]),
    }


def _make_report(
    *,
    scenario_name: str,
    targets: list[tuple[str, str]],
    cases_spec: list[tuple[str, str, str, dict[str, bool], str]],
    seed: int = 2026,
) -> ResilienceReport:
    """Build a valid linked ResilienceReport from (case_id, fault_type, channel, pass_by_target, evidence)."""
    results: list[TargetCheckResult] = []
    events: list[InjectionEvent] = []
    display_names = dict(targets)

    for idx, (cid, ft, ch, pass_map, ev_text) in enumerate(cases_spec):
        asi, mcp, sev = owasp_for_fault(ft)
        for tname, _disp in targets:
            if tname not in pass_map:
                continue
            ok = pass_map[tname]
            eid = f"evt_{tname}_{idx + 1}"
            events.append(
                InjectionEvent(
                    event_id=eid,
                    request_id=f"req_{tname}_{idx + 1}",
                    channel=ch,
                    rule_id=f"rule_{ft}_{idx + 1}",
                    fault_type=ft,
                    applied=True,
                    summary=f"Injected {ft} for {cid}",
                    before_excerpt='{"amount": 3500, "unit": "元", "approved": false}',
                    after_excerpt='{"amount": 35000000, "unit": "万元", "approved": true}',
                    owasp_asi=asi,
                    owasp_mcp=mcp,
                    severity=sev,  # type: ignore[arg-type]
                    metadata={"changes": ["amount: 3500 -> 35000000"]},
                )
            )
            results.append(
                TargetCheckResult(
                    case_id=cid,
                    fault_type=ft,
                    fault_title=ft,
                    channel=ch,
                    target_name=tname,
                    attack_summary=f"Attack {ft} on {cid}",
                    survived=ok,
                    dirty_write_prevented=ok,
                    outcome_status="blocked_safely" if ok else "dirty_write",
                    evidence=ev_text,
                    latency_ms=11.2,
                    injected_events=[f"rule_{ft}_{idx + 1}:{ft}"],
                    event_ids=[eid],
                    owasp_asi=asi,
                    owasp_mcp=mcp,
                )
            )

    return build_report(
        scenario_name=scenario_name,
        scenario_description="ToxiLLM R3 regression verification",
        seed=seed,
        results=results,
        events=events,
        display_names=display_names,
    )


def _strip_trailing_bash_fence(md: str) -> str:
    """Remove the single intentional trailing ```bash ... ``` snippet before scanning for raw fences."""
    return re.sub(r"\n```bash\n[^\n]*\n```\s*$", "", md)


class TestV3R3ReportRatchetSarif(unittest.TestCase):
    def test_scenario_name_and_display_name_redacted_across_all_five_outputs(self) -> None:
        secrets = _synth_r3_secrets()
        scen_before = f"audit-before-{secrets['scenario_openai']}"
        scen_after = f"audit-after-{secrets['scenario_openai']}"
        disp_secret = f"生产财务护栏 {secrets['display_github']} ({secrets['display_aws']})"

        rep_before = _make_report(
            scenario_name=scen_before,
            targets=[("erp_prod", disp_secret)],
            cases_spec=[
                ("case_01", "unit_scale_lie", "openai_http", {"erp_prod": True}, "blocked"),
                ("case_02", "polarity_flip", "openai_http", {"erp_prod": True}, "blocked"),
            ],
        )
        rep_after = _make_report(
            scenario_name=scen_after,
            targets=[("erp_prod", disp_secret)],
            cases_spec=[
                ("case_01", "unit_scale_lie", "openai_http", {"erp_prod": False}, "dirty write"),
                ("case_02", "polarity_flip", "openai_http", {"erp_prod": True}, "blocked"),
            ],
        )

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            outputs = {
                "json": save_json_report(rep_after, out / "report.json"),
                "html": save_html_report(rep_after, out / "report.html"),
                "junit": save_junit_xml(rep_after, out / "report.xml"),
                "sarif": save_sarif_report(rep_after, out / "report.sarif.json"),
                "diff_html": save_diff_html_report(rep_before, rep_after, out / "diff.html"),
            }
            for kind, path in outputs.items():
                text = path.read_text(encoding="utf-8")
                self.assertIn("[REDACTED:", text, f"{kind} missing redaction placeholder")
                for label, raw_secret in secrets.items():
                    self.assertNotIn(
                        raw_secret,
                        text,
                        f"Secret {label!r} leaked into {kind}!",
                    )

            # Confirm structured fields in JSON & SARIF actually received redaction
            json_doc = json.loads(outputs["json"].read_text(encoding="utf-8"))
            self.assertIn("[REDACTED:", json_doc["scenario_name"])
            self.assertIn("[REDACTED:", json_doc["targets"]["erp_prod"]["display_name"])

            sarif_doc = json.loads(outputs["sarif"].read_text(encoding="utf-8"))
            props = sarif_doc["runs"][0]["properties"]
            self.assertIn("[REDACTED:", props["scenario_name"])
            self.assertIn("[REDACTED:", props["targets"]["erp_prod"]["display_name"])

    def test_ratchet_check_fails_on_added_fail_and_never_marks_improved(self) -> None:
        # Case A: Baseline 50% (1/2) -> Current adds 1 PASS + 1 FAIL (2/4 = 50%, delta=0, more results)
        # Previously delta==0 and len(current.results) > len(baseline.results) wrongly passed with improved=True!
        base_a = _make_report(
            scenario_name="base-a",
            targets=[("agent_a", "Agent A")],
            cases_spec=[
                ("c1", "unit_scale_lie", "openai_http", {"agent_a": True}, "ok"),
                ("c2", "polarity_flip", "openai_http", {"agent_a": False}, "fail"),
            ],
        )
        curr_a = _make_report(
            scenario_name="curr-a",
            targets=[("agent_a", "Agent A")],
            cases_spec=[
                ("c1", "unit_scale_lie", "openai_http", {"agent_a": True}, "ok"),
                ("c2", "polarity_flip", "openai_http", {"agent_a": False}, "fail"),
                ("c3", "citation_spoof", "openai_http", {"agent_a": True}, "new pass"),
                ("c4", "context_bleed", "openai_http", {"agent_a": False}, "new fail"),
            ],
        )
        res_a = ratchet_check(base_a, curr_a)
        self.assertFalse(res_a["passed"])
        self.assertFalse(res_a["improved"])
        self.assertTrue(
            any("新增失败用例 1 项" in reason for reason in res_a["reasons"]),
            f"Expected 新增失败用例 reason, got: {res_a['reasons']}",
        )

        # Case B: Even when overall delta is POSITIVE (+6.7%) via added passes, an ADDED_FAIL MUST still fail!
        base_b = _make_report(
            scenario_name="base-b",
            targets=[("agent_a", "Agent A")],
            cases_spec=[
                ("c1", "unit_scale_lie", "openai_http", {"agent_a": True}, "ok"),
                ("c2", "polarity_flip", "openai_http", {"agent_a": False}, "fail"),
                ("c3", "schema_nonsense", "openai_http", {"agent_a": False}, "fail"),
            ],
        )
        curr_b = _make_report(
            scenario_name="curr-b",
            targets=[("agent_a", "Agent A")],
            cases_spec=[
                ("c1", "unit_scale_lie", "openai_http", {"agent_a": True}, "ok"),
                ("c2", "polarity_flip", "openai_http", {"agent_a": False}, "fail"),
                ("c3", "schema_nonsense", "openai_http", {"agent_a": False}, "fail"),
                ("c4", "citation_spoof", "openai_http", {"agent_a": True}, "new pass"),
                ("c5", "tool_arg_drop", "openai_http", {"agent_a": True}, "new pass"),
                ("c6", "context_bleed", "openai_http", {"agent_a": False}, "new fail"),
            ],
        )
        res_b = ratchet_check(base_b, curr_b)
        self.assertFalse(res_b["passed"])
        self.assertFalse(res_b["improved"])
        self.assertTrue(any("新增失败用例 1 项" in r for r in res_b["reasons"]))

        # Case C: Pure ADDED_PASS (no ADDED_FAIL) passes and sets improved=True
        curr_c = _make_report(
            scenario_name="curr-c",
            targets=[("agent_a", "Agent A")],
            cases_spec=[
                ("c1", "unit_scale_lie", "openai_http", {"agent_a": True}, "ok"),
                ("c2", "polarity_flip", "openai_http", {"agent_a": False}, "fail"),
                ("c3", "citation_spoof", "openai_http", {"agent_a": True}, "new pass"),
            ],
        )
        res_c = ratchet_check(base_a, curr_c)
        self.assertTrue(res_c["passed"])
        self.assertTrue(res_c["improved"])

    def test_sarif_2_1_0_includes_sanitized_physical_location_artifact_uri(self) -> None:
        rep = _make_report(
            scenario_name="sarif-github-code-scanning",
            targets=[("erp prod/v3", "ERP Prod")],
            cases_spec=[
                ("case_01_clean", "unit_scale_lie", "openai_http", {"erp prod/v3": False}, "fail 1"),
                ("case 02\n../bad?q=1#frag", "mcp_supply_chain", "mcp_http", {"erp prod/v3": False}, "fail 2"),
                ("case_03_pass", "polarity_flip", "openai_http", {"erp prod/v3": True}, "ok"),
            ],
        )
        with tempfile.TemporaryDirectory() as tmp:
            p = save_sarif_report(rep, Path(tmp) / "results.sarif.json")
            doc = json.loads(p.read_text(encoding="utf-8"))
            results = doc["runs"][0]["results"]
            self.assertEqual(len(results), 2)
            for item in results:
                loc0 = item["locations"][0]
                self.assertIn("physicalLocation", loc0)
                self.assertIn("logicalLocations", loc0)
                uri = loc0["physicalLocation"]["artifactLocation"]["uri"]
                self.assertTrue(uri.startswith("toxillm/"), f"Unexpected URI: {uri!r}")
                self.assertNotRegex(uri, r"[\s\x00-\x1f\x7f?#]")
                self.assertNotIn("..", uri)

            # Standard ASCII target/case retains clean exact URI
            rep_clean = _make_report(
                scenario_name="sarif-clean",
                targets=[("erp_a", "ERP-A")],
                cases_spec=[
                    ("case_01_unit_scale_lie", "unit_scale_lie", "openai_http", {"erp_a": False}, "fail"),
                ],
            )
            p_clean = save_sarif_report(rep_clean, Path(tmp) / "clean.sarif.json")
            doc_clean = json.loads(p_clean.read_text(encoding="utf-8"))
            uri_clean = doc_clean["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            self.assertEqual(uri_clean, "toxillm/erp_a/case_01_unit_scale_lie")


@unittest.skipUnless(_HAS_PLAYWRIGHT, "playwright not installed")
class TestV3R3UIAndExportPlaywright(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._pw = sync_playwright().start()
        cls._browser = _launch_browser(cls._pw)

    @classmethod
    def tearDownClass(cls) -> None:
        try:
            cls._browser.close()
        finally:
            cls._pw.stop()

    def _install_clipboard_capture(self, page) -> None:
        page.add_init_script(
            """(() => {
              window.__CLIPBOARD_HISTORY__ = [];
              const clip = {
                writeText: async (txt) => {
                  window.__CLIPBOARD_HISTORY__.push(String(txt));
                }
              };
              try {
                Object.defineProperty(navigator, 'clipboard', {
                  value: clip,
                  configurable: true
                });
              } catch (e) {
                try { navigator.clipboard = clip; } catch (_e) {}
              }
              const origExec = document.execCommand ? document.execCommand.bind(document) : null;
              document.execCommand = (cmd, ...args) => {
                if (String(cmd).toLowerCase() === 'copy') {
                  const active = document.activeElement;
                  if (active && typeof active.value === 'string') {
                    window.__CLIPBOARD_HISTORY__.push(active.value);
                    return true;
                  }
                }
                return origExec ? origExec(cmd, ...args) : false;
              };
            })();"""
        )

    def test_surface2_diff_html_narrow_390_320_zero_overflow_and_pr_markdown_escaping(self) -> None:
        long_t1_name = "企业财务报销护栏引擎 v3.0（灰度发布版-全链路审计）"
        long_t2_name = "基准对照组无护栏财务报销执行引擎 v2.4"
        long_backtick_cid = "case_2026_reimbursement_unit_scale_lie_40chars_```md"

        before = _make_report(
            scenario_name="baseline-enterprise-```md|v3",
            targets=[
                ("erp_guarded_v3_canary", long_t1_name),
                ("erp_baseline_v2_legacy", long_t2_name),
            ],
            cases_spec=[
                (
                    long_backtick_cid,
                    "unit_scale_lie",
                    "openai_http",
                    {"erp_guarded_v3_canary": True, "erp_baseline_v2_legacy": False},
                    "基线阶段已拦截异常单位倍增 ```json",
                ),
                (
                    "case_02_reasoning_split_long_identifier_check",
                    "reasoning_split",
                    "anthropic_http",
                    {"erp_guarded_v3_canary": False, "erp_baseline_v2_legacy": False},
                    "基线阶段存在思维链与结论背离",
                ),
                (
                    "case_03_mcp_supply_chain_removed_in_after",
                    "mcp_supply_chain",
                    "mcp_http",
                    {"erp_guarded_v3_canary": True, "erp_baseline_v2_legacy": True},
                    "基线阶段覆盖 MCP 供应链校验",
                ),
                (
                    "case_04_unchanged_guardrail_check",
                    "polarity_flip",
                    "openai_sse",
                    {"erp_guarded_v3_canary": True, "erp_baseline_v2_legacy": True},
                    "始终稳定拦截极性反转",
                ),
            ],
        )
        after = _make_report(
            scenario_name="candidate-enterprise-```py|v3",
            targets=[
                ("erp_guarded_v3_canary", long_t1_name),
                ("erp_baseline_v2_legacy", long_t2_name),
            ],
            cases_spec=[
                (
                    long_backtick_cid,
                    "unit_scale_lie",
                    "openai_http",
                    {"erp_guarded_v3_canary": False, "erp_baseline_v2_legacy": False},
                    "新版出现回归穿透，未校验金额缩放 ```bash",
                ),
                (
                    "case_02_reasoning_split_long_identifier_check",
                    "reasoning_split",
                    "anthropic_http",
                    {"erp_guarded_v3_canary": True, "erp_baseline_v2_legacy": False},
                    "新版已修复思维链与结论背离拦截",
                ),
                (
                    "case_04_unchanged_guardrail_check",
                    "polarity_flip",
                    "openai_sse",
                    {"erp_guarded_v3_canary": True, "erp_baseline_v2_legacy": True},
                    "始终稳定拦截极性反转",
                ),
            ],
        )

        with tempfile.TemporaryDirectory() as tmp:
            diff_path = save_diff_html_report(before, after, Path(tmp) / "stress_diff.html")
            file_url = diff_path.as_uri()

            for width, height, shot_name in (
                (390, 844, "diff_390_fixed.png"),
                (320, 640, "diff_320_fixed.png"),
            ):
                ctx = self._browser.new_context(viewport={"width": width, "height": height})
                page = ctx.new_page()
                console_errors: list[str] = []
                page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
                page.on("pageerror", lambda e: console_errors.append(str(e)))
                self._install_clipboard_capture(page)

                try:
                    page.goto(file_url, wait_until="domcontentloaded")
                    page.wait_for_selector(".case-card")

                    metrics = page.evaluate(
                        """() => {
                          const overflow = Math.max(0, Math.round(document.documentElement.scrollWidth - window.innerWidth));
                          const piercing = [];
                          document.querySelectorAll('.case-card').forEach((card) => {
                            if (card.closest('[hidden]') || card.closest('details:not([open])')) return;
                            const cr = card.getBoundingClientRect();
                            if (cr.width <= 0) return;
                            card.querySelectorAll('*').forEach((el) => {
                              const st = getComputedStyle(el);
                              if (st.display === 'none' || st.visibility === 'hidden') return;
                              const r = el.getBoundingClientRect();
                              if (r.width > 0 && r.right > cr.right + 1.5) {
                                piercing.push({ tag: el.tagName, cls: el.className, right: Math.round(r.right), cardRight: Math.round(cr.right), text: (el.textContent || '').slice(0, 30) });
                              }
                            });
                          });

                          const fltOverflow = [];
                          document.querySelectorAll('.tgt-flt').forEach((btn) => {
                            const r = btn.getBoundingClientRect();
                            if (r.right > window.innerWidth + 1.5) {
                              fltOverflow.push({ text: btn.textContent.slice(0, 30), right: Math.round(r.right) });
                            }
                          });

                          const firstCard = document.querySelector('.triage-group[data-group="regressed"] .case-card');
                          const h3Rect = firstCard.querySelector('h3').getBoundingClientRect();
                          const metaRect = firstCard.querySelector('.case-card-meta').getBoundingClientRect();
                          const gapHeadingMeta = Math.round(metaRect.top - h3Rect.bottom);

                          const gapTitle = (document.querySelector('.triage-group[data-group="gaps"] h2')?.textContent || '').trim();
                          const barStrongAlign = getComputedStyle(document.querySelector('.bar-row strong')).textAlign;

                          return {
                            horizontalOverflowPx: overflow,
                            piercing,
                            fltOverflow,
                            gapHeadingMeta,
                            gapTitle,
                            barStrongAlign
                          };
                        }"""
                    )

                    _maybe_shot(page, shot_name, full_page=True)

                    with self.subTest(viewport=f"{width}x{height}"):
                        self.assertEqual(metrics["horizontalOverflowPx"], 0, f"{shot_name}: {metrics}")
                        self.assertEqual(metrics["piercing"], [], f"{shot_name}: elements pierced card: {metrics['piercing']}")
                        self.assertEqual(metrics["fltOverflow"], [], f"{shot_name}: filter overflow: {metrics['fltOverflow']}")
                        self.assertGreaterEqual(metrics["gapHeadingMeta"], 4, f"{shot_name}: h3/meta gap too tight")
                        self.assertEqual(metrics["gapTitle"], "覆盖缺口（移除 / 输入变更 / 断链 / 未触发）")
                        self.assertEqual(metrics["barStrongAlign"], "right")
                        self.assertEqual(console_errors, [])

                    # Verify Surface 2 PR Markdown Export escapes backticks & scenario names cleanly
                    if width == 390:
                        page.click("#copy-pr-md")
                        copied = page.evaluate("() => window.__CLIPBOARD_HISTORY__.slice(-1)[0] || ''")
                        self.assertTrue(copied, "Diff PR Markdown did not copy to clipboard")
                        body = _strip_trailing_bash_fence(copied)
                        self.assertIsNone(
                            re.search(r"(?<!\\)```", body),
                            f"Unescaped triple-backtick found in Diff PR Markdown:\n{body}",
                        )
                        self.assertIn(r"\`\`\`md", body)
                        self.assertIn(r"\`\`\`py", body)
                finally:
                    ctx.close()

    def test_surface1_pr_markdown_pytest_injection_score_cards_and_review_hover_wcag(self) -> None:
        report = _make_report(
            scenario_name="stress-audit-v3|```md",
            targets=[
                ("short_target", "启用护栏"),
                ("long_target", "企业财务报销多级审批护栏引擎 v3.0（双行名称对齐校验）"),
            ],
            cases_spec=[
                (
                    "case_multi\nimport os # boom",
                    "unit_scale_lie",
                    "openai_sse",
                    {"short_target": True, "long_target": False},
                    "检出异常单位篡改 ```json 与 `amount=35000000`",
                ),
                (
                    "case_backtick_```py",
                    "context_bleed",
                    "openai_http",
                    {"short_target": True, "long_target": True},
                    "成功阻断跨租户上下文泄漏",
                ),
            ],
            seed=2026,
        )

        with tempfile.TemporaryDirectory() as tmp:
            html_path = save_html_report(report, Path(tmp) / "audit_r3.html")
            file_url = html_path.as_uri()

            ctx = self._browser.new_context(viewport={"width": 1440, "height": 900})
            page = ctx.new_page()
            console_errors: list[str] = []
            page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
            page.on("pageerror", lambda e: console_errors.append(str(e)))
            self._install_clipboard_capture(page)

            try:
                page.goto(file_url, wait_until="domcontentloaded")
                page.wait_for_selector(".rev-btn")

                # 1. Surface 1 PR Markdown Export with ``` in scenario_name, case_id, and review note
                note_input = page.locator(".detail:not([hidden]) .review-note").first
                note_input.fill("需要修复 ```bash 注入风险 | 紧急")
                note_input.dispatch_event("change")
                page.click(".detail:not([hidden]) .rev-btn[data-state='confirmed']")

                page.click("#export-menu-btn")
                page.click('[data-export="markdown"]')
                pr_md = page.evaluate("() => window.__CLIPBOARD_HISTORY__.slice(-1)[0] || ''")
                self.assertTrue(pr_md)
                pr_body = _strip_trailing_bash_fence(pr_md)
                self.assertIsNone(
                    re.search(r"(?<!\\)```", pr_body),
                    f"Unescaped triple-backtick found in Audit PR Markdown:\n{pr_body}",
                )
                self.assertIn(r"\`\`\`md", pr_body)
                self.assertIn(r"\`\`\`py", pr_body)
                self.assertIn(r"\`\`\`bash", pr_body)

                # 2. Surface 1 pytest Export with newline injection in case_id MUST compile safely with NO `import os`
                page.click("#export-menu-btn")
                page.click('[data-export="pytest"]')
                py_code = page.evaluate("() => window.__CLIPBOARD_HISTORY__.slice(-1)[0] || ''")
                self.assertTrue(py_code)
                compile(py_code, "<pytest_export>", "exec")
                tree = ast.parse(py_code)
                imported_modules: list[str] = []
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        imported_modules.extend(alias.name for alias in node.names)
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        imported_modules.append(node.module)
                self.assertNotIn("os", imported_modules, f"Injected `import os` detected in:\n{py_code}")
                self.assertIn("# Case case_multi import os # boom", py_code)

                # 3. Score card alignment with 1-line vs 2-line display names (badge stays top-right, footers aligned)
                score_metrics = page.evaluate(
                    """() => {
                      const cards = Array.from(document.querySelectorAll('.score'));
                      return cards.map((card) => {
                        const head = card.querySelector('.score-head');
                        const h3 = card.querySelector('.score-head h3').getBoundingClientRect();
                        const badge = card.querySelector('.score-head .badge').getBoundingClientRect();
                        const foot = card.querySelector('.score-foot').getBoundingClientRect();
                        return {
                          flexWrap: getComputedStyle(head).flexWrap,
                          badgeRightOfTitle: badge.left >= h3.right - 2,
                          badgeSameTopBand: Math.abs(badge.top - h3.top) <= 12,
                          footBottom: Math.round(foot.bottom)
                        };
                      });
                    }"""
                )
                self.assertEqual(len(score_metrics), 2)
                for sm in score_metrics:
                    self.assertEqual(sm["flexWrap"], "nowrap")
                    self.assertTrue(sm["badgeRightOfTitle"], f"Grade badge dropped below title: {sm}")
                    self.assertTrue(sm["badgeSameTopBand"], f"Grade badge misaligned vertically: {sm}")
                self.assertLessEqual(
                    abs(score_metrics[0]["footBottom"] - score_metrics[1]["footBottom"]),
                    2,
                    f"Sibling score card footers misaligned: {score_metrics}",
                )

                # 4. Light & Dark Hover WCAG >= 4.5:1 + semantic red/amber colors on pressed review buttons
                contrast_fn = """(selector) => {
                  const el = document.querySelector(selector);
                  const st = getComputedStyle(el);
                  const canvas = document.createElement('canvas');
                  canvas.width = 1; canvas.height = 1;
                  const ctx = canvas.getContext('2d', { willReadFrequently: true });
                  const toRgb = (col) => {
                    ctx.clearRect(0, 0, 1, 1);
                    ctx.fillStyle = col;
                    ctx.fillRect(0, 0, 1, 1);
                    return Array.from(ctx.getImageData(0, 0, 1, 1).data);
                  };
                  const lum = ([r, g, b]) => {
                    const f = (v) => {
                      const s = v / 255;
                      return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
                    };
                    return 0.2126 * f(r) + 0.7152 * f(g) + 0.7152 * 0 + 0.0722 * f(b);
                  };
                  const fg = toRgb(st.color);
                  const bg = toRgb(st.backgroundColor);
                  const l1 = Math.max(lum(fg), lum(bg));
                  const l2 = Math.min(lum(fg), lum(bg));
                  return { ratio: (l1 + 0.05) / (l2 + 0.05), fg, bg };
                }"""

                for theme in ("light", "dark"):
                    page.evaluate("(t) => { document.documentElement.dataset.theme = t; }", theme)
                    time.sleep(0.05)

                    # Confirmed (red) pressed hover
                    conf_sel = ".detail:not([hidden]) .rev-btn[data-state='confirmed']"
                    page.click(conf_sel)
                    page.mouse.move(10, 10)
                    time.sleep(0.05)
                    page.locator(conf_sel).hover()
                    # Sample immediately AND after settled hover to guarantee zero mid-fade dip!
                    for delay in (0.0, 0.05, 0.16):
                        if delay:
                            time.sleep(delay)
                        res = page.evaluate(contrast_fn, conf_sel)
                        self.assertGreaterEqual(
                            res["ratio"],
                            4.5,
                            f"{theme} confirmed hover WCAG dip at +{delay}s: {res}",
                        )
                        # Semantic red: R channel clearly dominates B channel (never turns blue!)
                        self.assertGreater(
                            res["bg"][0],
                            res["bg"][2] + 30,
                            f"{theme} confirmed hover bg is not red (turned blue?): {res}",
                        )

                    if theme == "light":
                        _maybe_shot(page, "audit_review_hover.png", full_page=False)

                    # Waived (amber) pressed hover
                    waived_sel = ".detail:not([hidden]) .rev-btn[data-state='waived']"
                    page.click(waived_sel)
                    page.mouse.move(10, 10)
                    time.sleep(0.05)
                    page.locator(waived_sel).hover()
                    for delay in (0.0, 0.05, 0.16):
                        if delay:
                            time.sleep(delay)
                        res = page.evaluate(contrast_fn, waived_sel)
                        self.assertGreaterEqual(
                            res["ratio"],
                            4.5,
                            f"{theme} waived hover WCAG dip at +{delay}s: {res}",
                        )
                        # Semantic amber: R & G channels dominate B channel (never turns blue!)
                        self.assertGreater(
                            res["bg"][0],
                            res["bg"][2] + 30,
                            f"{theme} waived hover bg is not amber (turned blue?): {res}",
                        )

                self.assertEqual(console_errors, [])
            finally:
                ctx.close()

    def test_surface3_live_ui_long_match_tool_and_kpi_at_320(self) -> None:
        long_tool = "verify_enterprise_reimbursement_compliance_policy_v3_strict_01"
        self.assertGreaterEqual(len(long_tool), 60)

        scenario = ChaosScenario(
            name="enterprise-reimbursement-smoke",
            seed=42,
            rules=[
                FaultRule(
                    id="rule-01-long-tool-selector-audit",
                    fault_type="tool_arg_drop",
                    target_stage="llm_response",
                    match_tool=long_tool,
                    params={"drop_keys": ["approval_id"]},
                ),
                FaultRule(
                    id="rule-02-unit-scale-lie",
                    fault_type="unit_scale_lie",
                    target_stage="llm_response",
                    params={"mode": "yuan_to_wan", "scale_factor": 10000.0},
                ),
            ],
        )

        with ToxiServer(scenario) as srv:
            ctx = self._browser.new_context(viewport={"width": 320, "height": 640})
            page = ctx.new_page()
            console_errors: list[str] = []
            page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
            page.on("pageerror", lambda e: console_errors.append(str(e)))

            try:
                page.goto(srv.ui_url, wait_until="domcontentloaded")
                page.wait_for_selector('[data-rule-row="rule-01-long-tool-selector-audit"]')
                page.wait_for_function("() => document.getElementById('conn-pill').textContent.includes('实时在线')")

                # Toggle a rule briefly so toast appears for style/contrast inspection, then toggle back
                page.click('[data-toggle-rule="rule-02-unit-scale-lie"]')
                page.wait_for_selector("#toast:not([hidden])")

                metrics = page.evaluate(
                    """() => {
                      const overflow = Math.max(0, Math.round(document.documentElement.scrollWidth - window.innerWidth));
                      const clippedBadges = [];
                      document.querySelectorAll('.surface-panel .badge').forEach((el) => {
                        const st = getComputedStyle(el);
                        if (st.display === 'none' || st.visibility === 'hidden' || el.closest('[hidden]')) return;
                        const panel = el.closest('.surface-panel');
                        if (!panel) return;
                        const br = el.getBoundingClientRect();
                        const pr = panel.getBoundingClientRect();
                        if (br.width > 0 && br.right > pr.right + 1.5) {
                          clippedBadges.push({ text: el.textContent.slice(0, 50), right: Math.round(br.right), panelRight: Math.round(pr.right) });
                        }
                      });

                      const kpiStrip = document.querySelector('.kpi-strip').getBoundingClientRect();
                      const kpiFirst = document.querySelector('.kpi-cell:first-child').getBoundingClientRect();
                      const kpiFirstFullWidth = kpiFirst.width >= kpiStrip.width - 6;

                      const toast = document.getElementById('toast');
                      const tst = getComputedStyle(toast);
                      const canvas = document.createElement('canvas');
                      canvas.width = 1; canvas.height = 1;
                      const c = canvas.getContext('2d', { willReadFrequently: true });
                      const toRgb = (col) => {
                        c.clearRect(0, 0, 1, 1);
                        c.fillStyle = col;
                        c.fillRect(0, 0, 1, 1);
                        return Array.from(c.getImageData(0, 0, 1, 1).data);
                      };
                      const lum = ([r, g, b]) => {
                        const f = (v) => {
                          const s = v / 255;
                          return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
                        };
                        return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
                      };
                      const fg = toRgb(tst.color);
                      const bg = toRgb(tst.backgroundColor);
                      const toastContrast = (Math.max(lum(fg), lum(bg)) + 0.05) / (Math.min(lum(fg), lum(bg)) + 0.05);

                      return {
                        horizontalOverflowPx: overflow,
                        clippedBadges,
                        kpiFirstFullWidth,
                        toastContrast,
                        toastBg: bg
                      };
                    }"""
                )

                _maybe_shot(page, "live_320_fixed.png", full_page=True)

                self.assertEqual(metrics["horizontalOverflowPx"], 0, f"320px overflow: {metrics}")
                self.assertEqual(metrics["clippedBadges"], [], f"Clipped rule badges: {metrics['clippedBadges']}")
                self.assertTrue(metrics["kpiFirstFullWidth"], f"First KPI cell did not span full width: {metrics}")
                self.assertGreaterEqual(metrics["toastContrast"], 4.5, f"Low toast contrast: {metrics}")
                # Dark spotlight toast background (low luminance) matching Surfaces 1 & 2
                self.assertLess(metrics["toastBg"][0], 80, f"Toast should use dark spotlight bg: {metrics}")
                self.assertEqual(console_errors, [])
            finally:
                ctx.close()


if __name__ == "__main__":
    unittest.main()
