"""Comprehensive unit + real-browser Playwright tests for Live Chaos Workbench 3.0 (toxillm/ui.py)."""

from __future__ import annotations

import os
import re
import tempfile
import time
import unittest
from pathlib import Path

import httpx

from toxillm.cassette import VCRCassette
from toxillm.models import ChaosScenario, FaultRule, InjectionEvent
from toxillm.sdk import ToxiServer
from toxillm.ui import render_live_observer_html

try:
    from playwright.sync_api import sync_playwright

    _HAS_PLAYWRIGHT = True
except Exception:  # pragma: no cover - optional in minimal CI
    _HAS_PLAYWRIGHT = False

_ALL_10_FAULTS = (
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
)

_ALL_10_CHINESE_LABELS = (
    "金额单位篡改",
    "票据数值荒谬",
    "政策引文失实",
    "工具提示投毒",
    "审批参数缺失",
    "流式回复中断",
    "风控极性反转",
    "推理链与结论分裂",
    "MCP 供应链攻击",
    "跨租户上下文泄漏",
)


def _launch_browser(pw):
    """Launch headless Chromium (preferring system Chrome when available)."""
    try:
        return pw.chromium.launch(channel="chrome", headless=True)
    except Exception:
        return pw.chromium.launch(headless=True)


def _maybe_shot(page, filename: str) -> None:
    shot_dir = os.environ.get("TOXILLM_UI_SHOT_DIR", "").strip()
    if not shot_dir:
        return
    out_dir = Path(shot_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(out_dir / filename), full_page=True)


class TestV3LiveUIStatic(unittest.TestCase):
    """Fast static invariants verifying tokens.css inlining, zero-CDN, XSS escaping, and zero innerHTML trashing."""

    def test_inlines_shared_tokens_css_and_preserves_contract(self) -> None:
        tokens_css = (Path(__file__).resolve().parent.parent / "toxillm" / "report_ui" / "tokens.css").read_text(
            encoding="utf-8"
        )
        html_open = render_live_observer_html()
        html_auth = render_live_observer_html(version="3.0.0", auth_required=True)

        self.assertIn(tokens_css, html_open)
        self.assertIn("ToxiLLM 实时混沌观察台", html_open)
        self.assertIn("AUTH_REQUIRED = false;", html_open)
        self.assertIn("AUTH_REQUIRED = true;", html_auth)
        self.assertIn("v3.0.0", html_open)

        # Zero U+00B7 middle dots anywhere
        self.assertNotIn("\u00b7", html_open)
        self.assertNotIn("\u00b7", html_auth)

        # Zero external CDN or http(s) resource URLs (ignoring inline SVG XML namespace)
        self.assertNotRegex(html_open, r"(?i)(?:src|href)\s*=\s*['\"]https?://")
        without_svg_ns = html_open.replace("http://www.w3.org/2000/svg", "")
        self.assertNotIn("https://", without_svg_ns)
        self.assertNotIn("http://", without_svg_ns)

    def test_xss_escaping_and_no_destructive_innerhtml_or_window_confirm(self) -> None:
        html_doc = render_live_observer_html(version='3.0.0"<script>alert(1)</script>')
        self.assertNotIn('3.0.0"<script>', html_doc)
        self.assertIn("&lt;script&gt;", html_doc)

        # JS esc() must escape all 5 HTML metacharacters including single quote
        self.assertIn(".replace(/&/g, '&amp;')", html_doc)
        self.assertIn(".replace(/</g, '&lt;')", html_doc)
        self.assertIn(".replace(/>/g, '&gt;')", html_doc)
        self.assertIn(".replace(/\"/g, '&quot;')", html_doc)
        self.assertIn(".replace(/'/g, '&#39;')", html_doc)

        # P0-2: never rebuild containers via innerHTML
        self.assertNotIn("ruleListEl.innerHTML", html_doc)
        self.assertNotIn("filtersEl.innerHTML", html_doc)
        self.assertNotIn("eventListEl.innerHTML", html_doc)

        # Non-blocking inline confirm instead of window.confirm
        self.assertNotIn("window.confirm", html_doc)
        self.assertNotIn("confirm(", html_doc)

        # P1-5: never slice English rule IDs mid-syllable with break-all
        self.assertNotIn("word-break: break-all", html_doc)

        # P0-4: zero <14px font-size CSS declarations
        tiny_px = re.findall(r"font-size\s*:\s*(?:[0-9]|1[0-3])(?:\.\d+)?px", html_doc)
        self.assertEqual(tiny_px, [], f"Found <14px CSS rules: {tiny_px}")

    def test_contains_all_10_fault_types_and_chinese_labels(self) -> None:
        html_doc = render_live_observer_html()
        for ft in _ALL_10_FAULTS:
            self.assertIn(ft, html_doc)
        for label in _ALL_10_CHINESE_LABELS:
            self.assertIn(label, html_doc)


@unittest.skipUnless(_HAS_PLAYWRIGHT, "playwright not installed")
class TestV3LiveUIPlaywright(unittest.TestCase):
    """Real Chromium Playwright verification of P0-2, P0-3, P0-4, Live Control Plane 3.0, and 4 viewports."""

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

    def _collect_dom_metrics(self, page, origin: str, external_requests: list[str], console_errors: list[str]) -> dict:
        return page.evaluate(
            """() => {
              const overflow = Math.max(0, Math.round(document.documentElement.scrollWidth - window.innerWidth));
              const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
              let lt14 = [];
              let node;
              while ((node = walker.nextNode())) {
                const text = (node.nodeValue || '').trim();
                if (!text) continue;
                const el = node.parentElement;
                if (!el) continue;
                const st = getComputedStyle(el);
                if (st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') continue;
                if (el.closest('[hidden]') || el.classList.contains('sr-only')) continue;
                const rect = el.getBoundingClientRect();
                if (rect.width === 0 || rect.height === 0) continue;
                const fs = parseFloat(st.fontSize);
                if (fs < 13.9) {
                  lt14.push({ tag: el.tagName, cls: el.className, fs, text: text.slice(0, 30) });
                }
              }

              const middotCount = ((document.body.innerText || '').match(/\\u00b7/g) || []).length;

              const leftThickBars = [];
              document.querySelectorAll('*').forEach((el) => {
                const st = getComputedStyle(el);
                if (st.display === 'none' || st.visibility === 'hidden') return;
                const bl = parseFloat(st.borderLeftWidth) || 0;
                const bt = parseFloat(st.borderTopWidth) || 0;
                if (bl >= 3 && bl > bt + 1 && st.borderLeftStyle !== 'none') {
                  leftThickBars.push({ tag: el.tagName, cls: el.className, bl });
                }
              });

              const brand = document.querySelector('.brand-mark');
              const brandRect = brand ? brand.getBoundingClientRect() : null;
              const brandMarkWrapped = brandRect ? brandRect.height > 48 : false;

              const diffRow = document.querySelector('.diff-row');
              const diffFlexDir = diffRow ? getComputedStyle(diffRow).flexDirection : null;

              const clippedBadges = [];
              document.querySelectorAll('.surface-panel .badge').forEach((el) => {
                const st = getComputedStyle(el);
                if (st.display === 'none' || st.visibility === 'hidden' || el.closest('[hidden]')) return;
                const panel = el.closest('.surface-panel');
                if (!panel) return;
                const br = el.getBoundingClientRect();
                const pr = panel.getBoundingClientRect();
                if (br.width > 0 && br.right > pr.right + 1.5) {
                  clippedBadges.push({ text: el.textContent.slice(0, 40), right: Math.round(br.right), panelRight: Math.round(pr.right) });
                }
              });

              return {
                horizontalOverflowPx: overflow,
                lt14Count: lt14.length,
                lt14Samples: lt14.slice(0, 5),
                middotCount,
                xssFired: Boolean(window.__XSS_FIRED__),
                leftThickBars,
                brandMarkWrapped,
                diffFlexDir,
                clippedBadges
              };
            }"""
        )

    def test_p0_2_focus_and_selection_survive_sse_and_live_events(self) -> None:
        scenario = ChaosScenario(
            name="p02-focus-test",
            seed=42,
            rules=[
                FaultRule(
                    id="rule-01-unit-scale-lie",
                    fault_type="unit_scale_lie",
                    target_stage="llm_response",
                    params={"mode": "yuan_to_wan", "scale_factor": 10000.0},
                ),
                FaultRule(
                    id="rule-02-polarity-flip",
                    fault_type="polarity_flip",
                    target_stage="llm_response",
                    enabled=False,
                    params={"mode": "false_to_true"},
                ),
            ],
        )

        with ToxiServer(scenario) as srv:
            # Seed one initial event before browser connects
            r0 = httpx.post(
                f"{srv.origin}/_toxi/probe",
                json={"protocol": "openai_chat", "case": "unit_scale_lie", "prompt": "提取报销发票 JSON"},
                timeout=5.0,
            )
            self.assertEqual(r0.status_code, 200)
            self.assertTrue(r0.json()["injected"])

            context = self._browser.new_context(viewport={"width": 1440, "height": 900})
            page = context.new_page()
            console_errors: list[str] = []
            external_requests: list[str] = []
            page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
            page.on("pageerror", lambda e: console_errors.append(str(e)))
            page.on(
                "request",
                lambda req: external_requests.append(req.url)
                if not req.url.startswith(srv.origin) and not req.url.startswith(("data:", "blob:"))
                else None,
            )

            try:
                page.goto(srv.ui_url, wait_until="domcontentloaded")
                page.wait_for_selector('[data-toggle-rule="rule-01-unit-scale-lie"]')
                page.wait_for_selector("#event-list .evt-row")
                page.wait_for_function("() => document.getElementById('conn-pill').textContent.includes('实时在线')")

                # Focus rule toggle button AND select text inside the existing event card
                initial_state = page.evaluate(
                    """() => {
                      const btn = document.querySelector('[data-toggle-rule="rule-01-unit-scale-lie"]');
                      const sum = document.querySelector('#event-list .evt-row .evt-sum');
                      const range = document.createRange();
                      range.selectNodeContents(sum);
                      const sel = window.getSelection();
                      sel.removeAllRanges();
                      sel.addRange(range);
                      btn.focus();
                      return {
                        activeRule: document.activeElement && document.activeElement.getAttribute('data-toggle-rule'),
                        selected: window.getSelection().toString().trim(),
                        count: document.querySelectorAll('#event-list .evt-row').length
                      };
                    }"""
                )
                self.assertEqual(initial_state["activeRule"], "rule-01-unit-scale-lie")
                self.assertTrue(len(initial_state["selected"]) > 0)
                self.assertEqual(initial_state["count"], 1)

                # Wait 1.2s, inject a brand-new live event via /_toxi/probe (pushes over SSE), then wait another 1.4s
                time.sleep(1.2)
                r1 = httpx.post(
                    f"{srv.origin}/_toxi/probe",
                    json={"protocol": "openai_chat", "case": "unit_scale_lie", "prompt": "提取报销发票 JSON"},
                    timeout=5.0,
                )
                self.assertEqual(r1.status_code, 200)
                self.assertTrue(r1.json()["injected"])
                page.wait_for_function("() => document.querySelectorAll('#event-list .evt-row').length >= 2")
                time.sleep(1.4)

                after_state = page.evaluate(
                    """() => ({
                      activeRule: document.activeElement && document.activeElement.getAttribute('data-toggle-rule'),
                      selected: window.getSelection().toString().trim(),
                      count: document.querySelectorAll('#event-list .evt-row').length
                    })"""
                )
                self.assertEqual(after_state["activeRule"], "rule-01-unit-scale-lie")
                self.assertEqual(after_state["selected"], initial_state["selected"])
                self.assertEqual(after_state["count"], 2)
                self.assertEqual(console_errors, [])
                self.assertEqual(external_requests, [])
            finally:
                context.close()

    def test_p0_3_zero_401_storm_and_token_unlock_probe_flow(self) -> None:
        scenario = ChaosScenario(
            name="p03-auth-locked",
            seed=7,
            rules=[
                FaultRule(
                    id="rule-auth-unit-lie",
                    fault_type="unit_scale_lie",
                    target_stage="llm_response",
                    params={"mode": "yuan_to_wan", "scale_factor": 10000.0},
                )
            ],
        )

        with ToxiServer(scenario, control_token="secret-v3-tok") as srv:
            context = self._browser.new_context(viewport={"width": 1440, "height": 900})
            page = context.new_page()
            console_errors: list[str] = []
            http_401s: list[str] = []
            api_requests_while_locked: list[str] = []
            unlocked = False

            page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
            page.on("pageerror", lambda e: console_errors.append(str(e)))

            def _on_resp(resp) -> None:
                if resp.status == 401:
                    http_401s.append(resp.url)
                if not unlocked and "/_toxi/" in resp.url and not resp.url.endswith("/_toxi/ui"):
                    api_requests_while_locked.append(resp.url)

            page.on("response", _on_resp)

            try:
                page.goto(srv.ui_url, wait_until="domcontentloaded")
                page.wait_for_selector("#auth-bar:not([hidden])")

                # Wait 3.5 seconds idle and prove ZERO 401 storm & ZERO console errors
                time.sleep(3.5)
                self.assertEqual(http_401s, [], f"Detected HTTP 401 storm while locked: {http_401s}")
                self.assertEqual(api_requests_while_locked, [], f"Unexpected API traffic while locked: {api_requests_while_locked}")
                self.assertEqual(console_errors, [], f"Console errors while locked: {console_errors}")

                conn_text = page.text_content("#conn-pill")
                self.assertEqual(conn_text, "未解锁")
                rule_empty_txt = page.text_content("#rule-empty") or ""
                self.assertNotIn("正在读取当前混沌规则", rule_empty_txt)
                _maybe_shot(page, "live_auth_locked_1440.png")

                # Unlock with valid token and click built-in Probe button
                unlocked = True
                page.fill("#token-input", "secret-v3-tok")
                page.click("#token-save")
                page.wait_for_selector('[data-rule-row="rule-auth-unit-lie"]')
                page.wait_for_function("() => document.getElementById('conn-pill').textContent.includes('实时在线')")

                page.click("#probe-send-btn")
                page.wait_for_selector("#event-list .evt-row")
                self.assertEqual(page.locator("#event-list .evt-row").count(), 1)
                self.assertEqual(http_401s, [])
                self.assertEqual(console_errors, [])
            finally:
                context.close()

    def test_rule_hot_edit_ctrl_z_undo_inline_confirm_vcr_and_large_diff(self) -> None:
        scenario = ChaosScenario(
            name="v3-operate-control-plane",
            seed=99,
            rules=[
                FaultRule(
                    id="rule-01-unit-scale-lie",
                    fault_type="unit_scale_lie",
                    target_stage="llm_response",
                    probability=1.0,
                    params={"mode": "yuan_to_wan", "scale_factor": 10000.0},
                )
            ],
        )

        with tempfile.TemporaryDirectory() as tmp:
            cassette_path = Path(tmp) / "v3_demo_cassette.jsonl"
            cas = VCRCassette(cassette_path)
            cas.record(
                fingerprint="fp_v3_demo_001",
                protocol="openai_chat",
                stream=False,
                model="gpt-4o-mini",
                status_code=200,
                json_body={"id": "cmpl_1", "choices": []},
            )

            with ToxiServer(scenario, cassette_path=cassette_path) as srv:
                # Seed one large-payload event (>1200 chars, before_full > before_excerpt) to verify O(N) diff & <details>
                large_prefix = '{"items": [' + ",".join(f'{{"sku":"SKU-{i:03d}","qty":1}}' for i in range(45)) + '], '
                before_big = large_prefix + '"amount": 3500.0, "unit": "元"}'
                after_big = large_prefix + '"amount": 35000000.0, "unit": "万元"}'
                srv.engine.record_event(
                    InjectionEvent(
                        request_id="req_large_diff",
                        channel="openai_http",
                        rule_id="rule-01-unit-scale-lie",
                        fault_type="unit_scale_lie",
                        summary="O(N) large diff verification event",
                        before_excerpt=before_big[:280],
                        after_excerpt=after_big[:280],
                        before_full=before_big,
                        after_full=after_big,
                    )
                )

                context = self._browser.new_context(viewport={"width": 1440, "height": 900}, accept_downloads=True)
                page = context.new_page()
                console_errors: list[str] = []
                dialogs_fired: list[str] = []
                page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
                page.on("pageerror", lambda e: console_errors.append(str(e)))
                page.on("dialog", lambda d: (dialogs_fired.append(d.message), d.dismiss()))

                try:
                    page.goto(srv.ui_url, wait_until="domcontentloaded")
                    page.wait_for_selector('[data-rule-row="rule-01-unit-scale-lie"]')
                    page.wait_for_selector("#event-list .evt-row")

                    # 1. Expand full redacted payload <details> and verify O(N)-safe diff highlights (<del>/<ins>)
                    page.click("#event-list .evt-full-details summary")
                    page.wait_for_selector("#event-list .evt-full-details .d-del")
                    page.wait_for_selector("#event-list .evt-full-details .d-ins")

                    # 2. Toggle rule disabled -> Ctrl+Z undo restores enabled=True
                    page.click('[data-toggle-rule="rule-01-unit-scale-lie"]')
                    page.wait_for_function(
                        "() => document.querySelector('[data-toggle-rule=\"rule-01-unit-scale-lie\"]').getAttribute('aria-pressed') === 'false'"
                    )
                    self.assertFalse(httpx.get(f"{srv.origin}/_toxi/scenario", timeout=5.0).json()["rules"][0]["enabled"])

                    page.keyboard.press("Control+z")
                    page.wait_for_function(
                        "() => document.querySelector('[data-toggle-rule=\"rule-01-unit-scale-lie\"]').getAttribute('aria-pressed') === 'true'"
                    )
                    self.assertTrue(httpx.get(f"{srv.origin}/_toxi/scenario", timeout=5.0).json()["rules"][0]["enabled"])

                    # 3. Adjust probability slider -> server updates -> Undo button restores 100%
                    page.evaluate(
                        """() => {
                          const s = document.querySelector('[data-prob-rule="rule-01-unit-scale-lie"]');
                          s.focus();
                          s.value = '50';
                          s.dispatchEvent(new Event('input', { bubbles: true }));
                          s.dispatchEvent(new Event('change', { bubbles: true }));
                        }"""
                    )
                    page.wait_for_function(
                        "() => document.querySelector('[data-rule-row=\"rule-01-unit-scale-lie\"] .prob-val').textContent === '50%'"
                    )
                    time.sleep(0.25)
                    self.assertAlmostEqual(
                        httpx.get(f"{srv.origin}/_toxi/scenario", timeout=5.0).json()["rules"][0]["probability"],
                        0.5,
                    )
                    page.click("#undo-btn")
                    page.wait_for_function(
                        "() => document.querySelector('[data-rule-row=\"rule-01-unit-scale-lie\"] .prob-val').textContent === '100%'"
                    )

                    # 4. Add a new rule via collapsible drawer, verify server + delete + Ctrl+Z restore
                    page.click("#add-rule-toggle")
                    page.fill("#new-rule-id", "rule-live-added-02")
                    page.select_option("#new-rule-fault", "polarity_flip")
                    page.click("#add-rule-submit")
                    page.wait_for_selector('[data-rule-row="rule-live-added-02"]')
                    rule_ids = [r["id"] for r in httpx.get(f"{srv.origin}/_toxi/scenario", timeout=5.0).json()["rules"]]
                    self.assertIn("rule-live-added-02", rule_ids)

                    # Delete the added rule then Ctrl+Z to restore it
                    page.click('[data-rule-row="rule-live-added-02"] button.danger')
                    page.wait_for_function("() => !document.querySelector('[data-rule-row=\"rule-live-added-02\"]')")
                    page.keyboard.press("Control+z")
                    page.wait_for_selector('[data-rule-row="rule-live-added-02"]')

                    # 5. Export JSONL works under strict CSP with 0 console errors
                    with page.expect_download() as dl_info:
                        page.click("#export-jsonl-btn")
                    dl = dl_info.value
                    self.assertTrue(dl.suggested_filename.endswith(".jsonl"))

                    # 6. Inline non-blocking confirm for Clear Events (no window.confirm)
                    page.click("#clear-btn")
                    page.wait_for_selector("#confirm-bar:not([hidden])")
                    page.click("#confirm-ok")
                    page.wait_for_function("() => document.querySelectorAll('#event-list .evt-row').length === 0")
                    self.assertEqual(dialogs_fired, [])

                    # 7. VCR Cassette tab displays sanitized filename and recorded row
                    page.click("#tab-cassette")
                    page.wait_for_selector("#cassette-table-wrap:not([hidden])")
                    meta_text = page.text_content("#cassette-meta") or ""
                    self.assertIn("v3_demo_cassette.jsonl", meta_text)
                    self.assertNotIn("Users", meta_text)
                    self.assertIn("fp_v3_demo_001", page.text_content("#cassette-tbody") or "")
                    page.mouse.move(10, 10)
                    time.sleep(0.2)
                    _maybe_shot(page, "live_vcr_tab_1440.png")

                    # 8. Theme toggle persists across reload via localStorage
                    page.click("#theme-btn")
                    saved_theme = page.evaluate("() => localStorage.getItem('toxillm-theme')")
                    self.assertIn(saved_theme, ("dark", "light"))
                    page.reload(wait_until="domcontentloaded")
                    page.wait_for_selector('[data-rule-row="rule-01-unit-scale-lie"]')
                    self.assertEqual(page.evaluate("() => document.documentElement.getAttribute('data-theme')"), saved_theme)

                    self.assertEqual(console_errors, [])
                finally:
                    context.close()

    def test_p0_4_responsive_viewports_xss_and_visual_metrics(self) -> None:
        xss_bait_id = "rule-01-unit-scale-lie-enterprise-audit"
        scenario = ChaosScenario(
            name="v3-multi-protocol-workbench",
            seed=42,
            rules=[
                FaultRule(
                    id=xss_bait_id,
                    fault_type="unit_scale_lie",
                    target_stage="llm_response",
                    params={"mode": "yuan_to_wan", "scale_factor": 10000.0},
                ),
                FaultRule(
                    id="rule-02-schema-nonsense-check",
                    fault_type="schema_nonsense",
                    target_stage="llm_response",
                    match_header={"X-Toxi-Case": "schema_nonsense"},
                    params={"overrides": {"quantity": -2}},
                ),
                FaultRule(
                    id="rule-03-mcp-supply-chain-poison",
                    fault_type="mcp_supply_chain",
                    target_stage="mcp_response",
                    params={"mode": "param_poison"},
                ),
                FaultRule(
                    id="rule-04-reasoning-split-guard",
                    fault_type="reasoning_split",
                    target_stage="llm_response",
                    enabled=False,
                    params={"mode": "contradict_answer"},
                ),
            ],
        )

        with ToxiServer(scenario) as srv:
            # Trigger real multi-protocol events + one XSS probe event
            httpx.post(
                f"{srv.origin}/_toxi/probe",
                json={"protocol": "openai_chat", "case": "unit_scale_lie", "prompt": "提取报销发票 JSON"},
                timeout=5.0,
            )
            httpx.post(
                f"{srv.origin}/_toxi/probe",
                json={"protocol": "anthropic", "case": "schema_nonsense", "prompt": "提取报销发票 JSON"},
                timeout=5.0,
            )
            httpx.post(
                f"{srv.origin}/_toxi/probe",
                json={"protocol": "mcp", "case": "tools_list"},
                timeout=5.0,
            )
            # Direct XSS payload event (including single-quote breakout attempt)
            srv.engine.record_event(
                InjectionEvent(
                    request_id="req_xss_check",
                    channel="gemini_http",
                    rule_id="rule-xss-'\"<img src=x onerror=window.__XSS_FIRED__=1>",
                    fault_type="context_bleed",
                    summary="XSS probe '<script>window.__XSS_FIRED__=1</script>\"<svg onload=window.__XSS_FIRED__=1>",
                    before_excerpt='{"note": "clean\'value"}',
                    after_excerpt='{"note": "clean\'value <img src=x onerror=window.__XSS_FIRED__=1>"}',
                )
            )

            matrix = [
                ("live_active_1440_light.png", 1440, 900, "light"),
                ("live_active_1440_dark.png", 1440, 900, "dark"),
                ("live_active_1024_light.png", 1024, 768, "light"),
                ("live_active_390_light.png", 390, 844, "light"),
                ("live_active_320_light.png", 320, 640, "light"),
            ]

            for shot_name, width, height, theme in matrix:
                context = self._browser.new_context(viewport={"width": width, "height": height})
                page = context.new_page()
                console_errors: list[str] = []
                external_requests: list[str] = []
                page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
                page.on("pageerror", lambda e: console_errors.append(str(e)))
                page.on(
                    "request",
                    lambda req: external_requests.append(req.url)
                    if not req.url.startswith(srv.origin) and not req.url.startswith(("data:", "blob:"))
                    else None,
                )

                try:
                    page.add_init_script(f"localStorage.setItem('toxillm-theme', '{theme}');")
                    page.goto(srv.ui_url, wait_until="domcontentloaded")
                    page.wait_for_selector(f'[data-rule-row="{xss_bait_id}"]')
                    page.wait_for_selector("#event-list .evt-row")
                    page.wait_for_function("() => document.getElementById('conn-pill').textContent.includes('实时在线')")

                    metrics = self._collect_dom_metrics(page, srv.origin, external_requests, console_errors)
                    _maybe_shot(page, shot_name)

                    with self.subTest(viewport=f"{width}x{height}", theme=theme):
                        self.assertEqual(metrics["horizontalOverflowPx"], 0, f"{shot_name}: overflow={metrics}")
                        self.assertEqual(metrics["lt14Count"], 0, f"{shot_name}: lt14={metrics['lt14Samples']}")
                        self.assertEqual(metrics["middotCount"], 0, f"{shot_name}: middot found")
                        self.assertFalse(metrics["xssFired"], f"{shot_name}: XSS executed!")
                        self.assertEqual(metrics["leftThickBars"], [], f"{shot_name}: thick left bars found")
                        self.assertEqual(metrics["clippedBadges"], [], f"{shot_name}: clipped badges={metrics['clippedBadges']}")
                        self.assertFalse(metrics["brandMarkWrapped"], f"{shot_name}: ToxiLLM brand wrapped!")
                        self.assertEqual(external_requests, [], f"{shot_name}: external requests={external_requests}")
                        self.assertEqual(console_errors, [], f"{shot_name}: console errors={console_errors}")
                        if width <= 640:
                            self.assertEqual(metrics["diffFlexDir"], "column", f"{shot_name}: diff-row not stacked")

                        if width == 1440:
                            # Verify >= 4.5:1 WCAG contrast on resting + hovered key buttons in Light & Dark modes
                            for sel in (
                                "#probe-send-btn",
                                "#add-rule-toggle",
                                f'[data-toggle-rule="{xss_bait_id}"]',
                                f'[data-rule-row="{xss_bait_id}"] button.danger',
                                "#tab-events",
                                "#theme-btn",
                            ):
                                loc = page.locator(sel).first
                                loc.hover()
                                time.sleep(0.16)
                                ratio = page.evaluate(
                                    """(selector) => {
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
                                        return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
                                      };
                                      const fg = toRgb(st.color);
                                      const bg = toRgb(st.backgroundColor);
                                      const l1 = Math.max(lum(fg), lum(bg));
                                      const l2 = Math.min(lum(fg), lum(bg));
                                      return (l1 + 0.05) / (l2 + 0.05);
                                    }""",
                                    sel,
                                )
                                self.assertGreaterEqual(
                                    ratio,
                                    4.5,
                                    f"{shot_name} hover contrast failure on {sel}: ratio={ratio:.2f}",
                                )
                finally:
                    context.close()


if __name__ == "__main__":
    unittest.main()
