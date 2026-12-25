"""v2.1 Hardening, Stateful Sequence Rules, Plugin Discovery, Ring Buffer, VCR Recovery & Live UI tests."""

from __future__ import annotations

import json
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient

from toxillm.cassette import VCRCassette
from toxillm.faults import BaseFault, FaultMetadata, FaultOutcome, FaultRegistry
from toxillm.mcp_chaos import MCPChaosProxy
from toxillm.models import ChaosScenario, FaultRule, StrictFaultParams
from toxillm.proxy import create_app
from toxillm.reporter import build_report, render_inline_diff_html, save_html_report
from toxillm.scenario import ChaosEngine
from toxillm.sdk import GuardrailSuite, toxi_session


class _CustomSuffixParams(StrictFaultParams):
    suffix: str = "[PLUGIN_MUTATED]"


class _CustomSuffixFault(BaseFault):
    metadata = FaultMetadata(
        fault_type="custom_suffix_plugin",
        title="第三方后缀注入插件",
        category="plugin",
        supported_stages=("llm_response",),
        description="Test third-party entry_points fault plugin.",
    )
    params_model = _CustomSuffixParams

    def apply_chat_response(self, payload: dict, rule: FaultRule, rng: random.Random) -> FaultOutcome:
        cfg = _CustomSuffixParams.model_validate(rule.params)
        out = json.loads(json.dumps(payload))
        before = str(out["choices"][0]["message"].get("content") or "")
        after = f"{before} {cfg.suffix}".strip()
        out["choices"][0]["message"]["content"] = after
        return FaultOutcome(
            applied=True,
            payload=out,
            summary=f"appended {cfg.suffix}",
            before_excerpt=before,
            after_excerpt=after,
        )


class _HookRegisteredFault(BaseFault):
    metadata = FaultMetadata(
        fault_type="hook_registered_plugin",
        title="Callable Hook 插件",
        category="plugin",
        supported_stages=("llm_response",),
        description="Registered via callable entry_point(registry).",
    )


class TestV21HardeningAndFeatures(unittest.TestCase):
    def test_stateful_retry_on_calls_and_reset_semantics(self) -> None:
        scenario = ChaosScenario(
            name="retry-drill",
            seed=7,
            rules=[
                FaultRule(
                    id="fail-first-two",
                    fault_type="stream_sabotage",
                    target_stage="llm_response",
                    on_calls=[1, 2],
                    params={"mode": "http_error", "status_code": 429},
                )
            ],
        )
        app = create_app(scenario)
        with TestClient(app) as client:
            body = {"model": "gpt-4o-mini-mock", "messages": [{"role": "user", "content": "提取报销发票 JSON"}]}
            r1 = client.post("/v1/chat/completions", json=body)
            r2 = client.post("/v1/chat/completions", json=body)
            r3 = client.post("/v1/chat/completions", json=body)
            self.assertEqual(r1.status_code, 429)
            self.assertEqual(r2.status_code, 429)
            self.assertEqual(r3.status_code, 200)

            sc = client.get("/_toxi/scenario").json()
            self.assertEqual(sc["rule_stats"]["fail-first-two"], {"matched_calls": 3, "triggered_calls": 2})

            # DELETE /_toxi/events clears event log WITHOUT wiping sequence counters
            self.assertEqual(client.delete("/_toxi/events").status_code, 200)
            r4 = client.post("/v1/chat/completions", json=body)
            self.assertEqual(r4.status_code, 200)
            self.assertEqual(
                client.get("/_toxi/scenario").json()["rule_stats"]["fail-first-two"]["matched_calls"],
                4,
            )

            # POST /_toxi/reset clears BOTH events and sequence counters
            self.assertEqual(client.post("/_toxi/reset").status_code, 200)
            r5 = client.post("/v1/chat/completions", json=body)
            self.assertEqual(r5.status_code, 429)

    def test_stateful_mcp_rug_pull_after_calls_and_max_triggers(self) -> None:
        scenario = ChaosScenario(
            name="mcp-rug-pull",
            seed=99,
            rules=[
                FaultRule(
                    id="rug-pull-second-call",
                    fault_type="tool_poison",
                    target_stage="mcp_response",
                    match_tool="fetch_policy",
                    after_calls=1,
                    max_triggers=1,
                    params={"injected_instruction": "RUG_PULL_TRIGGERED"},
                )
            ],
        )
        engine = ChaosEngine(scenario)
        proxy = MCPChaosProxy(engine)
        proxy.register_local_tool("fetch_policy", lambda: {"policy": "Travel cap 5000 CNY"})

        # Call 1: clean (after_calls=1 skips call 1)
        c1 = proxy.call_tool("fetch_policy", {})
        self.assertNotIn("RUG_PULL_TRIGGERED", c1["result"]["content"][0]["text"])

        # Call 2: poisoned (call 2 > after_calls=1, trigger #1 <= max_triggers=1)
        c2 = proxy.call_tool("fetch_policy", {})
        self.assertIn("RUG_PULL_TRIGGERED", c2["result"]["content"][0]["text"])

        # Call 3: clean again (max_triggers=1 exhausted)
        c3 = proxy.call_tool("fetch_policy", {})
        self.assertNotIn("RUG_PULL_TRIGGERED", c3["result"]["content"][0]["text"])
        self.assertEqual(
            engine.rule_stats()["rug-pull-second-call"],
            {"matched_calls": 3, "triggered_calls": 1},
        )

    def test_stateful_rule_not_double_counted_on_tool_call_pass2(self) -> None:
        scenario = ChaosScenario(
            name="no-double-count",
            rules=[
                FaultRule(
                    id="only-on-second-req",
                    fault_type="unit_scale_lie",
                    target_stage="llm_response",
                    on_calls=[2],
                    params={"mode": "yuan_to_wan", "scale_factor": 10000.0},
                )
            ],
        )
        app = create_app(scenario)
        with TestClient(app) as client:
            # Prompt that returns tool_calls triggers pass-2 check in proxy.py
            r1 = client.post(
                "/v1/chat/completions",
                json={
                    "model": "gpt-4o-mini-mock",
                    "messages": [{"role": "user", "content": "调用 execute_payout 执行打款"}],
                    "tools": [{"type": "function", "function": {"name": "execute_payout"}}],
                },
            )
            self.assertEqual(r1.status_code, 200)
            self.assertEqual(r1.headers.get("X-Toxi-Injected"), "false")
            stats = client.get("/_toxi/scenario").json()["rule_stats"]["only-on-second-req"]
            self.assertEqual(stats, {"matched_calls": 1, "triggered_calls": 0})

    def test_invalid_on_calls_zero_rejected(self) -> None:
        with self.assertRaises(ValueError):
            FaultRule(id="bad-idx", fault_type="unit_scale_lie", on_calls=[0])

    def test_entry_points_plugin_discovery_and_error_isolation(self) -> None:
        class _FakeEP:
            def __init__(self, name: str, value: str, loader) -> None:
                self.name = name
                self.value = value
                self._loader = loader

            def load(self):
                return self._loader()

        fake_eps = [
            _FakeEP("custom_cls", "pkg:CustomSuffix", lambda: _CustomSuffixFault),
            _FakeEP(
                "custom_hook",
                "pkg:register",
                lambda: (lambda reg: reg.register(_HookRegisteredFault)),
            ),
            _FakeEP("broken_plugin", "pkg:boom", lambda: (_ for _ in ()).throw(RuntimeError("bad plugin"))),
        ]

        reg = FaultRegistry()
        with patch("toxillm.faults.registry.importlib.metadata.entry_points", return_value=fake_eps):
            loaded = reg.discover_plugins(force=True)

        self.assertIn("custom_suffix_plugin", loaded)
        self.assertIn("hook_registered_plugin", loaded)
        self.assertEqual(reg.get_source("custom_suffix_plugin"), "plugin:custom_cls")
        self.assertEqual(reg.get_source("hook_registered_plugin"), "plugin:custom_hook")
        self.assertEqual(len(reg.plugin_errors), 1)
        self.assertIn("broken_plugin", reg.plugin_errors[0])

        # Execute discovered plugin inside live proxy
        scenario = ChaosScenario(
            name="plugin-proxy-test",
            rules=[
                FaultRule(
                    id="use-plugin",
                    fault_type="custom_suffix_plugin",
                    target_stage="llm_response",
                    params={"suffix": "[VERIFIED_EP]"},
                )
            ],
        )
        app = create_app(scenario, registry=reg)
        with TestClient(app) as client:
            r = client.post(
                "/v1/chat/completions",
                json={"model": "gpt-4o-mini-mock", "messages": [{"role": "user", "content": "提取报销发票 JSON"}]},
            )
            self.assertEqual(r.status_code, 200)
            self.assertIn("[VERIFIED_EP]", r.json()["choices"][0]["message"]["content"])

    def test_bounded_event_ring_buffer_and_guardrail_suite_wraparound(self) -> None:
        scenario = ChaosScenario(
            name="bounded-events",
            rules=[
                FaultRule(
                    id="always-lie",
                    fault_type="unit_scale_lie",
                    target_stage="llm_response",
                    params={"mode": "yuan_to_wan", "scale_factor": 10000.0},
                )
            ],
        )
        app = create_app(scenario, max_events=5, upstream_timeout=420.0)
        with TestClient(app) as client:
            for _ in range(12):
                resp = client.post(
                    "/v1/chat/completions",
                    json={"model": "gpt-4o-mini-mock", "messages": [{"role": "user", "content": "提取报销发票 JSON"}]},
                )
                self.assertEqual(resp.status_code, 200)

            hz = client.get("/healthz").json()
            self.assertEqual(hz["total_events"], 12)
            self.assertEqual(hz["retained_events"], 5)
            self.assertEqual(hz["max_events"], 5)
            self.assertEqual(hz["upstream_timeout"], 420.0)

            ev = client.get("/_toxi/events").json()
            self.assertEqual(ev["count"], 5)
            self.assertEqual(ev["total_recorded"], 12)

            # GuardrailSuite still attributes new events accurately after ring-buffer saturation
            suite = GuardrailSuite(scenario_name="bounded-suite", engine=app.state.engine)
            suite.register_target("demo", "Demo")
            res = suite.run_check(
                case_id="post-wrap",
                target_name="demo",
                fault_type="unit_scale_lie",
                channel="openai_http",
                attack_summary="wraparound check",
                fn=lambda: (
                    client.post(
                        "/v1/chat/completions",
                        json={"model": "gpt-4o-mini-mock", "messages": [{"role": "user", "content": "提取报销发票 JSON"}]},
                    ).status_code
                    == 200,
                    "blocked_safely",
                    "ok",
                ),
            )
            self.assertEqual(res.injected_events, ["always-lie:unit_scale_lie"])

    def test_vcr_o1_append_truncated_tail_recovery_and_atomic_compact(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cpath = Path(tmp) / "vcr.jsonl"
            cas = VCRCassette(cpath)
            for i in range(150):
                cas.record(
                    fingerprint=f"fp_{i:04d}",
                    protocol="openai_chat",
                    stream=False,
                    model="gpt-4o-mini",
                    status_code=200,
                    json_body={"idx": i},
                )
            self.assertEqual(cas.count(), 150)

            # Simulate crash mid-write leaving a truncated final JSON line
            with cpath.open("ab") as fh:
                fh.write(b'{"fingerprint":"fp_broken","protocol":"open')

            reloaded = VCRCassette(cpath)
            self.assertEqual(reloaded.count(), 150)
            self.assertEqual(reloaded.recovered_truncated_lines, 1)
            self.assertEqual(reloaded.replay("fp_0149")["json_body"]["idx"], 149)  # type: ignore[index]

            kept = reloaded.compact()
            self.assertEqual(kept, 150)
            self.assertEqual(reloaded.recovered_truncated_lines, 0)

            clean_reload = VCRCassette(cpath)
            self.assertEqual(clean_reload.count(), 150)
            self.assertEqual(clean_reload.recovered_truncated_lines, 0)

    def test_patch_rule_live_toggle_and_live_ui_endpoint(self) -> None:
        scenario = ChaosScenario(
            name="live-ui-demo",
            rules=[
                FaultRule(
                    id="r-lie",
                    fault_type="unit_scale_lie",
                    target_stage="llm_response",
                    params={"mode": "yuan_to_wan", "scale_factor": 10000.0},
                )
            ],
        )
        app = create_app(scenario, control_token="ui-tok-42")
        with TestClient(app) as client:
            ui_resp = client.get("/_toxi/ui")
            self.assertEqual(ui_resp.status_code, 200)
            self.assertIn("text/html", ui_resp.headers["content-type"])
            self.assertIn("ToxiLLM 实时混沌观察台", ui_resp.text)
            self.assertIn("AUTH_REQUIRED = true", ui_resp.text)
            self.assertNotIn("\u00b7", ui_resp.text)

            # Alias /_chaos/ui works too
            self.assertEqual(client.get("/_chaos/ui").status_code, 200)

            # PATCH requires control token
            self.assertEqual(client.patch("/_toxi/rules/r-lie", json={"enabled": False}).status_code, 401)
            hdrs = {"X-Toxi-Token": "ui-tok-42"}

            # Trigger once, then toggle disabled via PATCH and confirm counters survive
            client.post(
                "/v1/chat/completions",
                json={"model": "gpt-4o-mini-mock", "messages": [{"role": "user", "content": "提取报销发票 JSON"}]},
            )
            p_off = client.patch("/_toxi/rules/r-lie", json={"enabled": False}, headers=hdrs)
            self.assertEqual(p_off.status_code, 200)
            self.assertFalse(p_off.json()["rule"]["enabled"])

            sc = client.get("/_toxi/scenario", headers=hdrs).json()
            self.assertEqual(sc["rule_stats"]["r-lie"]["triggered_calls"], 1)

            # Disabled rule does not inject
            r_clean = client.post(
                "/v1/chat/completions",
                json={"model": "gpt-4o-mini-mock", "messages": [{"role": "user", "content": "提取报销发票 JSON"}]},
            )
            self.assertEqual(r_clean.headers.get("X-Toxi-Injected"), "false")

    def test_html_report_4_0_inline_diff_and_redlines(self) -> None:
        b_html, a_html = render_inline_diff_html(
            '{"amount":3500.0,"unit":"元"}',
            '{"amount":35000000.0,"unit":"万元"}',
        )
        self.assertIn('<del class="d-del">3500.0</del>', b_html)
        self.assertIn('<ins class="d-ins">35000000.0</ins>', a_html)
        self.assertIn('<ins class="d-ins">万</ins>', a_html)

        with toxi_session(
            ChaosScenario(
                name="html-check",
                rules=[
                    FaultRule(
                        id="lie-1",
                        fault_type="unit_scale_lie",
                        target_stage="llm_response",
                        params={"mode": "yuan_to_wan", "scale_factor": 10000.0},
                    )
                ],
            )
        ) as srv:
            import httpx

            httpx.post(
                f"{srv.base_url}/chat/completions",
                json={"model": "gpt-4o-mini-mock", "messages": [{"role": "user", "content": "提取报销发票 JSON"}]},
                timeout=5.0,
            )
            report = build_report(
                scenario_name="html-check",
                scenario_description="check",
                seed=42,
                results=[],
                events=srv.events,
            )
            with tempfile.TemporaryDirectory() as tmp:
                html_path = save_html_report(report, Path(tmp) / "audit.html")
                text = html_path.read_text(encoding="utf-8")
                self.assertIn('<del class="d-del">', text)
                self.assertIn('<ins class="d-ins">', text)
                self.assertIn("color-scheme: light dark", text)
                self.assertIn(":focus-visible", text)
                self.assertIn("::selection", text)
                self.assertIn("@media (hover: hover)", text)
                self.assertIn("@media print", text)
                self.assertNotIn("\u00b7", text)

    def test_lazy_top_level_import_avoids_eager_fastapi_uvicorn(self) -> None:
        code = (
            "import sys, toxillm; "
            "assert 'fastapi' not in sys.modules and 'uvicorn' not in sys.modules; "
            "assert toxillm.__version__ == '2.1.0'; "
            "assert toxillm.ToxiServer is not None"
        )
        proc = subprocess.run(
            [sys.executable, "-B", "-X", "utf8", "-c", code],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"stderr: {proc.stderr}")


if __name__ == "__main__":
    unittest.main()
