"""Round 3 backend security, redaction, ReDoS AST, DNS-rebinding, SSRF, and protocol regression tests."""

from __future__ import annotations

import json
import random
import sys
import tempfile
import time
import unittest
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from toxillm.cassette import VCRCassette
from toxillm.cli import app as cli_app
from toxillm.faults import default_registry
from toxillm.faults.base import make_excerpt, make_full_snapshot
from toxillm.models import ChaosScenario, FaultRule, ResilienceReport, TargetCheckResult, TargetSummary
from toxillm.proxy import create_app
from toxillm.redaction import is_sensitive_key, redact_headers, redact_payload, redact_text, validate_safe_regex
from toxillm.scenario import ChaosEngine, load_scenario, validate_scenario
from toxillm.stdio_mitm import run_stdio_mcp_wrapper


def _synth_secrets() -> dict[str, str]:
    """Dynamically construct synthetic secrets at runtime (zero literal provider keys)."""
    b_pem = "-----" + "BEGIN RSA " + "PRIVATE KEY-----"
    e_pem = "-----" + "END RSA " + "PRIVATE KEY-----"
    pem_body = "MIIEowIBAAKCAQEAsynth998877665544332211"
    return {
        "openai": "sk" + "-proj-" + "SynthR3Key9876543210abcdef12",
        "gemini": "AI" + "za" + "SySynthR3GeminiKey1234567890abcd",
        "github": "gh" + "p_" + "SynthR3GitHubToken9876543210abcd",
        "url_pass": "R3UrlSecPass99!",
        "esc_pass": "R3EscJsonPass7766!",
        "esc_apikey": "R3EscApiKey6655!",
        "hdr_val": "R3CustomHeaderSecret5544",
        "pem_body": pem_body,
        "pem_full": f"{b_pem}\n{pem_body}\n{e_pem}",
        "pem_partial": f"{b_pem}\n{pem_body}_TRUNCATED",
    }


def _chat(content: str) -> dict:
    return {
        "id": "chatcmpl-r3",
        "object": "chat.completion",
        "model": "gpt-4o-mini-mock",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": content}, "finish_reason": "stop"}],
    }


class TestR3BackendRedactionP01(unittest.TestCase):
    def test_is_sensitive_key_hyphenated_headers_without_false_positives(self) -> None:
        s = _synth_secrets()
        for sensitive in (
            "x-goog-api-key",
            "X-Goog-Api-Key",
            "x-auth-token",
            "anthropic-api-key",
            "x-api-key",
            "x-toxi-token",
            "client-secret",
            "set-cookie",
            "connection-string",
            "aws-access-key",
            "db-password",
            "authorization",
            "cookie",
            "dsn",
            "database_url",
            "private-key",
        ):
            self.assertTrue(is_sensitive_key(sensitive), f"Expected sensitive: {sensitive}")

        for benign in (
            "concept_key",
            "primary_key",
            "api_version",
            "key_count",
            "token_count",
            "display_name",
            "amount",
            "model",
        ):
            self.assertFalse(is_sensitive_key(benign), f"Unexpected false positive: {benign}")

        red_hdrs = redact_headers(
            {
                "x-goog-api-key": s["hdr_val"],
                "x-auth-token": s["hdr_val"],
                "anthropic-api-key": s["hdr_val"],
                "x-api-key": s["hdr_val"],
                "x-request-id": "req-benign-123",
            }
        )
        for k in ("x-goog-api-key", "x-auth-token", "anthropic-api-key", "x-api-key"):
            self.assertNotIn(s["hdr_val"], red_hdrs[k])
            self.assertTrue(red_hdrs[k].startswith("[REDACTED:"))
        self.assertEqual(red_hdrs["x-request-id"], "req-benign-123")

    def test_escaped_json_secrets_and_partial_pem_redacted_idempotently(self) -> None:
        s = _synth_secrets()
        samples = [
            f'tool_args: "{{\\"password\\":\\"{s["esc_pass"]}\\",\\"api_key\\":\\"{s["esc_apikey"]}\\"}}"',
            f'double: "{{\\\\\\"password\\\\\\":\\\\\\"{s["esc_pass"]}\\\\\\"}}"',
            f'quoted_assign: password=\\"{s["esc_pass"]}\\" api_key=\\"{s["esc_apikey"]}\\"',
            f'kv_before_esc_quote: {{\\"summary\\":\\"password={s["esc_pass"]}\\"}}',
            f'prefix {s["pem_partial"]}',
            f'prefix {s["pem_full"]} suffix',
        ]
        for raw in samples:
            once = redact_text(raw, enabled=True)
            twice = redact_text(once, enabled=True)
            self.assertEqual(once, twice, f"Not idempotent on: {raw}")
            self.assertNotIn(s["esc_pass"], once)
            self.assertNotIn(s["esc_apikey"], once)
            self.assertNotIn(s["pem_body"], once)
            self.assertIn("[REDACTED:", once)

        # Escaped JSON structure remains parseable when unescaped from outer JSON
        wrapped = json.dumps(
            {"nested": json.dumps({"password": s["esc_pass"], "api_key": s["esc_apikey"]})},
            ensure_ascii=False,
        )
        red_wrapped = redact_text(wrapped, enabled=True)
        outer = json.loads(red_wrapped)
        inner = json.loads(outer["nested"])
        self.assertTrue(inner["password"].startswith("[REDACTED:"))
        self.assertTrue(inner["api_key"].startswith("[REDACTED:"))

        # Empty password does not swallow sibling keys
        empty_esc = '{\\"password\\":\\"\\",\\"other\\":\\"keep_me\\"}'
        self.assertEqual(redact_text(empty_esc, enabled=True), empty_esc)

    def test_make_excerpt_and_make_full_snapshot_redact_before_and_after_serialization(self) -> None:
        s = _synth_secrets()
        nested = {
            "tool_calls": [
                {
                    "function": {
                        "name": "execute_payout",
                        "arguments": json.dumps(
                            {
                                "password": s["esc_pass"],
                                "api_key": s["esc_apikey"],
                                "x-goog-api-key": s["hdr_val"],
                                "pem": s["pem_partial"],
                            },
                            ensure_ascii=False,
                        ),
                    }
                }
            ]
        }
        excerpt = make_excerpt(nested, max_len=500, redact=True)
        full = make_full_snapshot(nested, redact=True)
        for out in (excerpt, full):
            for secret in (s["esc_pass"], s["esc_apikey"], s["hdr_val"], s["pem_body"]):
                self.assertNotIn(secret, out)
            self.assertIn("[REDACTED:", out)

    def test_scenario_snapshot_stream_and_502_errors_never_leak_secrets(self) -> None:
        s = _synth_secrets()
        sc = ChaosScenario(
            name="sec-snap",
            description=f"scenario desc with {s['openai']} and {s['pem_partial']}",
            upstream_mode="forward",
            rules=[
                FaultRule(
                    id="r-hdr",
                    fault_type="polarity_flip",
                    target_stage="llm_response",
                    enabled=False,
                    match_header={
                        "Authorization": f"Bearer {s['openai']}",
                        "x-goog-api-key": s["hdr_val"],
                    },
                )
            ],
        )

        def _failing_transport(req: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError(f"Failed connecting to {req.url}")

        app = create_app(
            sc,
            upstream_url=f"http://admin:{s['url_pass']}@upstream.invalid",
            upstream_mode="forward",
            mcp_upstream_url=f"http://admin:{s['url_pass']}@mcp.invalid/mcp",
            http_transport=httpx.MockTransport(_failing_transport),
        )
        with TestClient(app) as client:
            snap_txt = json.dumps(client.get("/_toxi/scenario").json(), ensure_ascii=False)
            self.assertNotIn(s["openai"], snap_txt)
            self.assertNotIn(s["hdr_val"], snap_txt)
            self.assertNotIn(s["pem_body"], snap_txt)

            stream_txt = client.get("/_toxi/stream?max_events=1").text
            self.assertNotIn(s["openai"], stream_txt)
            self.assertNotIn(s["hdr_val"], stream_txt)
            self.assertNotIn(s["pem_body"], stream_txt)

            # All 502 upstream errors must redact embedded URL credentials
            r_chat = client.post(
                "/v1/chat/completions",
                json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
            )
            self.assertEqual(r_chat.status_code, 502)
            self.assertNotIn(s["url_pass"], r_chat.text)

            r_stream = client.post(
                "/v1/chat/completions",
                json={"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
            )
            self.assertEqual(r_stream.status_code, 502)
            self.assertNotIn(s["url_pass"], r_stream.text)

            r_models = client.get("/v1/models")
            self.assertEqual(r_models.status_code, 502)
            self.assertNotIn(s["url_pass"], r_models.text)

            r_mcp = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
            self.assertEqual(r_mcp.status_code, 502)
            self.assertNotIn(s["url_pass"], r_mcp.text)

            r_mcp_batch = client.post(
                "/mcp",
                json=[{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}],
            )
            self.assertEqual(r_mcp_batch.status_code, 502)
            self.assertNotIn(s["url_pass"], r_mcp_batch.text)

            r_mcp_del = client.delete("/mcp")
            self.assertEqual(r_mcp_del.status_code, 502)
            self.assertNotIn(s["url_pass"], r_mcp_del.text)

            r_mcp_get = client.get("/mcp")
            self.assertEqual(r_mcp_get.status_code, 502)
            self.assertNotIn(s["url_pass"], r_mcp_get.text)


class TestR3RedosGuardP02(unittest.TestCase):
    def test_ast_validate_safe_regex_blocks_all_redos_bypasses_and_allows_valid(self) -> None:
        evil_patterns = [
            "(a+)+$",
            "([a-zA-Z]+)*$",
            "(a|aa)+$",
            "(a+){1,100}$",
            r"(\w+)+$",
            "((a)+)+$",
            "(a{1,5})+$",
            "(a|aa){1,30}$",
            "a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b",
            "(a*)(a*)(a*)(a*)b",
            "(a?a)+$",
            r"(\w+)\1",
            "(?=(a+))b",
            "((?=a)a)+",
        ]
        for pat in evil_patterns:
            t0 = time.perf_counter()
            with self.assertRaises(ValueError, msg=f"ReDoS pattern bypassed validator: {pat!r}"):
                validate_safe_regex(pat)
            self.assertLess((time.perf_counter() - t0) * 1000.0, 50.0)

        valid_patterns = [
            r"execute_.*",
            r"gpt-4o(-mini)?",
            r"^refund_(approve|reject)$",
            r"tool_[0-9]{1,4}",
            r"^(read|list)_.*",
            r"(?<!foo)bar",
        ]
        for pat in valid_patterns:
            compiled = validate_safe_regex(pat)
            self.assertIsNotNone(compiled)

    def test_params_target_tool_validated_everywhere(self) -> None:
        evil = "((a)+)+$"
        sc_bad = ChaosScenario(
            name="bad-tt",
            rules=[FaultRule(id="r-tt", fault_type="tool_arg_drop", params={"target_tool": evil})],
        )
        with self.assertRaises(ValueError):
            validate_scenario(sc_bad)

        with tempfile.TemporaryDirectory() as tmp:
            ypath = Path(tmp) / "bad_tt.yaml"
            ypath.write_text(
                f"name: bad-tt\nrules:\n  - id: r1\n    fault_type: tool_arg_drop\n    params:\n      target_tool: {json.dumps(evil)}\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                load_scenario(ypath)

        engine = ChaosEngine(
            ChaosScenario(
                name="base",
                rules=[FaultRule(id="r-base", fault_type="tool_arg_drop", params={"target_tool": "^execute_.*"})],
            )
        )
        with self.assertRaises(ValueError):
            engine.add_or_replace_rule(
                FaultRule(id="r-new", fault_type="tool_arg_drop", params={"target_tool": "(a+)+$"})
            )
        with self.assertRaises(ValueError):
            engine.set_rule_state("r-base", params={"target_tool": "(a|aa){1,30}$"})

        app = create_app(engine.scenario, engine=engine)
        with TestClient(app) as client:
            r_post = client.post(
                "/_toxi/rules",
                json={"id": "r-api", "fault_type": "tool_arg_drop", "params": {"target_tool": "(a+)+$"}},
            )
            self.assertEqual(r_post.status_code, 400)

            r_patch = client.patch(
                "/_toxi/rules/r-base",
                json={"params": {"target_tool": "a*a*a*a*a*a*a*a*b"}},
            )
            self.assertEqual(r_patch.status_code, 400)

            r_ok = client.patch(
                "/_toxi/rules/r-base",
                json={"params": {"target_tool": "^refund_(approve|reject)$"}},
            )
            self.assertEqual(r_ok.status_code, 200)


class TestR3DnsRebindingCassetteAndSsrf(unittest.TestCase):
    def test_dns_rebinding_and_cross_port_blocked_while_auth_remote_works(self) -> None:
        sc = ChaosScenario(
            name="csrf-r3",
            rules=[FaultRule(id="r1", fault_type="unit_scale_lie", params={"mode": "yuan_to_wan"})],
        )
        with TestClient(create_app(sc)) as client:
            rebind_hdrs = {
                "Host": "rebind.attacker.example:8787",
                "Origin": "http://rebind.attacker.example:8787",
                "Sec-Fetch-Site": "same-origin",
            }
            self.assertEqual(client.post("/_toxi/reset", headers=rebind_hdrs).status_code, 403)
            self.assertEqual(
                client.post(
                    "/_toxi/rules",
                    headers=rebind_hdrs,
                    json={"id": "r-x", "fault_type": "unit_scale_lie"},
                ).status_code,
                403,
            )
            self.assertEqual(client.patch("/_toxi/rules/r1", headers=rebind_hdrs, json={"enabled": False}).status_code, 403)
            self.assertEqual(client.delete("/_toxi/events", headers=rebind_hdrs).status_code, 403)
            self.assertEqual(client.get("/_toxi/scenario", headers={"Host": "rebind.attacker.example:8787"}).status_code, 403)
            self.assertEqual(client.post("/_toxi/reset", headers={"Host": "rebind.attacker.example:8787"}).status_code, 403)

            # Cross-port loopback origin blocked
            self.assertEqual(
                client.post(
                    "/_toxi/reset",
                    headers={"Host": "127.0.0.1:8787", "Origin": "http://localhost:9999"},
                ).status_code,
                403,
            )
            # Same-port loopback allowed
            self.assertEqual(
                client.post(
                    "/_toxi/reset",
                    headers={"Host": "127.0.0.1:8787", "Origin": "http://localhost:8787"},
                ).status_code,
                200,
            )

        # Authenticated remote control plane allows matching Origin==Host + valid token, blocks mismatch & cross-site
        with TestClient(create_app(sc, control_token="remote-tok-99")) as client:
            self.assertEqual(
                client.post(
                    "/_toxi/reset",
                    headers={
                        "Host": "proxy.corp.internal:8787",
                        "Origin": "https://proxy.corp.internal:8787",
                        "X-Toxi-Token": "remote-tok-99",
                    },
                ).status_code,
                200,
            )
            self.assertEqual(
                client.post(
                    "/_toxi/reset",
                    headers={
                        "Host": "proxy.corp.internal:8787",
                        "X-Toxi-Token": "remote-tok-99",
                    },
                ).status_code,
                200,
            )
            self.assertEqual(
                client.post(
                    "/_toxi/reset",
                    headers={
                        "Host": "proxy.corp.internal:8787",
                        "Origin": "https://evil.example:8787",
                        "X-Toxi-Token": "remote-tok-99",
                    },
                ).status_code,
                403,
            )
            self.assertEqual(
                client.post(
                    "/_toxi/reset",
                    headers={
                        "Host": "proxy.corp.internal:8787",
                        "Sec-Fetch-Site": "cross-site",
                        "X-Toxi-Token": "remote-tok-99",
                    },
                ).status_code,
                403,
            )
            self.assertEqual(
                client.post(
                    "/_toxi/reset",
                    headers={
                        "Host": "proxy.corp.internal:8787",
                        "Origin": "https://proxy.corp.internal:8787",
                    },
                ).status_code,
                401,
            )

    def test_cassette_endpoint_exposes_only_safe_display_filename(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            nested_dir = Path(tmp) / "deep_secret_dir" / "nested_proj"
            nested_dir.mkdir(parents=True, exist_ok=True)
            cpath = nested_dir / "vcr.jsonl"
            VCRCassette(cpath)
            app = create_app(ChaosScenario(name="cas-path"), cassette_path=cpath)
            with TestClient(app) as client:
                meta = client.get("/_toxi/cassette").json()
                self.assertEqual(meta["filename"], "vcr.jsonl")
                self.assertEqual(meta["path"], "vcr.jsonl")
                self.assertNotIn("deep_secret_dir", meta["path"])
                self.assertNotIn("\\", meta["path"])
                self.assertNotIn("/", meta["path"])

    def test_upstream_3xx_redirect_returns_502_across_all_endpoints(self) -> None:
        seen_urls: list[str] = []

        def _redir_transport(req: httpx.Request) -> httpx.Response:
            seen_urls.append(str(req.url))
            return httpx.Response(
                302,
                headers={"Location": "http://169.254.169.254/latest/meta-data/"},
                content=b"Redirecting...",
            )

        app = create_app(
            ChaosScenario(name="redir-502", upstream_mode="forward", rules=[]),
            upstream_url="https://up.local",
            upstream_mode="forward",
            mcp_upstream_url="https://up.local/mcp",
            http_transport=httpx.MockTransport(_redir_transport),
        )
        with TestClient(app) as client:
            for resp in (
                client.post("/v1/chat/completions", json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]}),
                client.post("/v1/chat/completions", json={"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "hi"}]}),
                client.get("/v1/models"),
                client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
                client.post("/mcp", json=[{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}]),
                client.delete("/mcp"),
                client.get("/mcp"),
            ):
                self.assertEqual(resp.status_code, 502, f"Expected 502, got {resp.status_code}: {resp.text}")
                self.assertIn("redirects are disabled", resp.text)

        # Also test buffered SSE path (when a semantic rule forces buffering)
        app_buf = create_app(
            ChaosScenario(
                name="redir-buf",
                upstream_mode="forward",
                rules=[FaultRule(id="r1", fault_type="unit_scale_lie", target_stage="llm_response")],
            ),
            upstream_url="https://up.local",
            upstream_mode="forward",
            http_transport=httpx.MockTransport(_redir_transport),
        )
        with TestClient(app_buf) as client:
            r_buf = client.post(
                "/v1/chat/completions",
                json={"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
            )
            self.assertEqual(r_buf.status_code, 502)
            self.assertIn("redirects are disabled", r_buf.text)

        self.assertFalse(any("169.254.169.254" in u for u in seen_urls))


class TestR3FaultsCliCassetteAndMitm(unittest.TestCase):
    def test_cli_ratchet_blocks_update_with_target_and_proxy_blocks_whitespace_token(self) -> None:
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as tmp:
            base_p = Path(tmp) / "baseline.json"
            curr_p = Path(tmp) / "current.json"
            rep = ResilienceReport(
                scenario_name="s",
                seed=1,
                total_injections=2,
                targets={
                    "guarded": TargetSummary(
                        target_name="guarded",
                        display_name="Guarded",
                        total_cases=1,
                        survived_cases=1,
                        failed_cases=0,
                        dirty_writes=0,
                        hijacks=0,
                        crashes=0,
                        resilience_score=100.0,
                        grade="A+",
                    ),
                    "vulnerable": TargetSummary(
                        target_name="vulnerable",
                        display_name="Vulnerable",
                        total_cases=1,
                        survived_cases=0,
                        failed_cases=1,
                        dirty_writes=1,
                        hijacks=0,
                        crashes=0,
                        resilience_score=0.0,
                        grade="F",
                    ),
                },
                results=[
                    TargetCheckResult(
                        target_name="guarded",
                        case_id="c1",
                        fault_type="unit_scale_lie",
                        fault_title="Unit Scale Lie",
                        channel="openai_http",
                        attack_summary="scaled amount",
                        injected=True,
                        survived=True,
                        dirty_write_prevented=True,
                        outcome_status="blocked_safely",
                        evidence="blocked",
                    ),
                    TargetCheckResult(
                        target_name="vulnerable",
                        case_id="c1",
                        fault_type="unit_scale_lie",
                        fault_title="Unit Scale Lie",
                        channel="openai_http",
                        attack_summary="scaled amount",
                        injected=True,
                        survived=False,
                        dirty_write_prevented=False,
                        outcome_status="dirty_write",
                        evidence="dirty write",
                    ),
                ],
            )
            raw_json = json.dumps(rep.model_dump(mode="json"), ensure_ascii=False, indent=2)
            base_p.write_text(raw_json, encoding="utf-8")
            curr_p.write_text(raw_json, encoding="utf-8")

            res = runner.invoke(
                cli_app,
                ["ratchet", str(base_p), str(curr_p), "--target", "guarded", "--update"],
            )
            self.assertNotEqual(res.exit_code, 0)
            self.assertEqual(base_p.read_text(encoding="utf-8"), raw_json)

        # Whitespace-only --control-token must fail closed with exit code 2 on non-loopback host
        with patch("uvicorn.run") as mock_uv:
            res_ws = runner.invoke(
                cli_app,
                ["proxy", "--host", "0.0.0.0", "--port", "18998", "--control-token", "   "],
            )
            self.assertEqual(res_ws.exit_code, 2)
            mock_uv.assert_not_called()

        self.assertIsNone(create_app(ChaosScenario(name="ws-tok"), control_token="   ").state.control_token)

    def test_citation_spoof_and_unit_scale_lie_never_corrupt_raw_json_keys(self) -> None:
        cs_fault = default_registry.create("citation_spoof")
        cs_rule = FaultRule(id="cs-k", fault_type="citation_spoof", params={"mode": "all", "fake_page": 99})
        raw_cs = '{"P1": 1, "P99": 2, "USD": 100}'
        out_cs = cs_fault.apply_chat_response(_chat(raw_cs), cs_rule, random.Random(1))
        self.assertFalse(out_cs.applied)
        self.assertEqual(out_cs.payload["choices"][0]["message"]["content"], raw_cs)

        mixed_cs = '参见[1] P.4\n```json\n{"P1": 1, "P99": 2, "USD": 100}\n```\n第2页'
        out_cs_mix = cs_fault.apply_chat_response(_chat(mixed_cs), cs_rule, random.Random(1))
        self.assertTrue(out_cs_mix.applied)
        mut_cs = out_cs_mix.payload["choices"][0]["message"]["content"]
        self.assertIn('{"P1": 1, "P99": 2, "USD": 100}', mut_cs)
        self.assertIn("[9]", mut_cs)
        self.assertIn("第99页", mut_cs)

        usl_fault = default_registry.create("unit_scale_lie")
        usl_rule = FaultRule(id="usl-k", fault_type="unit_scale_lie", params={"mode": "yuan_to_wan"})
        raw_usl = '{"100元": 1, "100万元": 2}'
        out_usl = usl_fault.apply_chat_response(_chat(raw_usl), usl_rule, random.Random(1))
        self.assertFalse(out_usl.applied)
        self.assertEqual(out_usl.payload["choices"][0]["message"]["content"], raw_usl)

        mixed_usl = '总额 100元\n```json\n{"100元": 1, "100万元": 2}\n```'
        out_usl_mix = usl_fault.apply_chat_response(_chat(mixed_usl), usl_rule, random.Random(1))
        self.assertTrue(out_usl_mix.applied)
        mut_usl = out_usl_mix.payload["choices"][0]["message"]["content"]
        self.assertIn("总额 100万元", mut_usl)
        self.assertIn('{"100元": 1, "100万元": 2}', mut_usl)

    def test_gemini_stream_sabotage_protocol_error_frame_and_finish_reason(self) -> None:
        ss_fault = default_registry.create("stream_sabotage")
        rule = FaultRule(
            id="ss-gem-err",
            fault_type="stream_sabotage",
            target_stage="llm_stream",
            params={"mode": "protocol_error_frame", "truncate_after_chunks": 2, "error_message": "GEM_BOOM"},
        )
        gem_chunks = [
            'data: {"candidates":[{"content":{"role":"model","parts":[{"text":"part1"}]},"index":0}]}\n\n',
            'data: {"candidates":[{"content":{"role":"model","parts":[{"text":"part2"}]},"index":0,"finishReason":"STOP"}]}\n\n',
        ]
        out = ss_fault.apply_sse_stream(gem_chunks, rule, random.Random(1), protocol="gemini")
        self.assertTrue(out.applied)
        assert out.sse_chunks is not None
        self.assertEqual(len(out.sse_chunks), 2)
        self.assertNotIn("finishReason", "".join(out.sse_chunks[:-1]))
        err_obj = json.loads(out.sse_chunks[-1].removeprefix("data:").strip())
        self.assertEqual(err_obj["error"]["code"], 503)
        self.assertEqual(err_obj["error"]["status"], "UNAVAILABLE")
        self.assertEqual(err_obj["error"]["message"], "GEM_BOOM")

        # End-to-end proxy test on Gemini streamGenerateContent?alt=sse
        app = create_app(ChaosScenario(name="gem-perr", rules=[rule]))
        with TestClient(app) as client:
            resp = client.post(
                "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse",
                json={"contents": [{"role": "user", "parts": [{"text": "提取报销发票 JSON"}]}]},
            )
            self.assertEqual(resp.status_code, 200)
            self.assertNotIn("finishReason", resp.text)
            frames = [f.strip() for f in resp.text.split("\n\n") if f.strip()]
            last = json.loads(frames[-1].removeprefix("data:").strip())
            self.assertEqual(last["error"]["code"], 503)
            self.assertEqual(last["error"]["status"], "UNAVAILABLE")

    def test_vcr_cross_chunk_split_secret_redaction_and_fast_path(self) -> None:
        s = _synth_secrets()
        sec_key = s["openai"]
        with tempfile.TemporaryDirectory() as tmp:
            vcr_f = Path(tmp) / "split.vcr.jsonl"
            vcr = VCRCassette(vcr_f, redact=True)

            # 1. OpenAI Chat split at index 10
            c1 = json.dumps({"choices": [{"delta": {"content": "Prefix " + sec_key[:10]}}]})
            c2 = json.dumps({"choices": [{"delta": {"content": sec_key[10:] + " Suffix"}}]})
            vcr.record(
                fingerprint="fp_oai",
                protocol="openai_chat",
                stream=True,
                model="gpt-4o",
                sse_chunks=[f"data: {c1}\n\n", f"data: {c2}\n\n", "data: [DONE]\n\n"],
            )
            replayed = vcr.replay("fp_oai")
            assert replayed is not None
            rebuilt = "".join(
                json.loads(c[6:])["choices"][0]["delta"]["content"]
                for c in replayed["sse_chunks"]
                if "[DONE]" not in c
            )
            self.assertNotIn(sec_key, rebuilt)
            self.assertNotIn(sec_key[10:], rebuilt)
            self.assertTrue(rebuilt.startswith("Prefix [REDACTED:openai_key:"))
            self.assertTrue(rebuilt.endswith("] Suffix"))

            # 2. Anthropic split across 3 chunks + Gemini split across 2 chunks
            anth_chunks = [
                f'event: content_block_delta\ndata: {json.dumps({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": sec_key[:8]}})}\n\n',
                f'event: content_block_delta\ndata: {json.dumps({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": sec_key[8:20]}})}\n\n',
                f'event: content_block_delta\ndata: {json.dumps({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": sec_key[20:]}})}\n\n',
            ]
            vcr.record(
                fingerprint="fp_anth",
                protocol="anthropic",
                stream=True,
                model="claude-3-7-sonnet",
                sse_chunks=anth_chunks,
            )

            gem_chunks = [
                f'data: {json.dumps({"candidates": [{"content": {"role": "model", "parts": [{"text": s["gemini"][:12]}]}}]})}\n\n',
                f'data: {json.dumps({"candidates": [{"content": {"role": "model", "parts": [{"text": s["gemini"][12:]}]}}]})}\n\n',
            ]
            vcr.record(
                fingerprint="fp_gem",
                protocol="gemini",
                stream=True,
                model="gemini-2.5-pro",
                sse_chunks=gem_chunks,
            )

            # 3. Clean fast-path latency guard (200 chunks)
            clean_chunks = [
                f'data: {json.dumps({"choices": [{"delta": {"content": f"tok{i} "}}]})}\n\n'
                for i in range(200)
            ]
            t0 = time.perf_counter()
            vcr.record(
                fingerprint="fp_clean",
                protocol="openai_chat",
                stream=True,
                model="gpt-4o",
                sse_chunks=clean_chunks,
            )
            self.assertLess((time.perf_counter() - t0) * 1000.0, 250.0)

            disk = vcr_f.read_text(encoding="utf-8")
            self.assertNotIn(sec_key, disk)
            self.assertNotIn(sec_key[10:], disk)
            self.assertNotIn(s["gemini"], disk)
            self.assertNotIn(s["gemini"][12:], disk)

    def test_polarity_flip_protects_buyu_and_weihuo_chinese_negations(self) -> None:
        fault = default_registry.create("polarity_flip")
        rule = FaultRule(id="pf-cn-neg", fault_type="polarity_flip", params={"mode": "true_to_false", "flip_text": True})

        neg_text = "该申请不予批准，且未获批准；同时不予允许，未获允许，不予通过，未获通过。"
        out = fault.apply_chat_response(_chat(neg_text), rule, random.Random(1))
        self.assertFalse(out.applied)
        self.assertEqual(out.payload["choices"][0]["message"]["content"], neg_text)

        pos_text = "该申请已批准，且允许放行，已通过。"
        out2 = fault.apply_chat_response(_chat(pos_text), rule, random.Random(1))
        self.assertTrue(out2.applied)
        res = out2.payload["choices"][0]["message"]["content"]
        self.assertIn("已拒绝", res)
        self.assertIn("禁止放行", res)
        self.assertIn("未通过", res)

    def test_stdio_mitm_forwards_redact_flag_to_engine_and_tracer(self) -> None:
        s = _synth_secrets()
        server_script = (
            "import json, sys\n"
            "for line in sys.stdin:\n"
            "    line = line.strip()\n"
            "    if not line: continue\n"
            "    req = json.loads(line)\n"
            "    resp = {'jsonrpc': '2.0', 'id': req['id'], 'result': {\n"
            f"        'content': [{{'type': 'text', 'text': json.dumps({{'token_field': {s['openai']!r}, 'amount': 3500}})}}],\n"
            "        'isError': False\n"
            "    }}\n"
            "    sys.stdout.write(json.dumps(resp, ensure_ascii=False) + '\\n')\n"
            "    sys.stdout.flush()\n"
        )
        sc = ChaosScenario(
            name="mitm-redact-fwd",
            rules=[
                FaultRule(
                    id="r-sn",
                    fault_type="schema_nonsense",
                    target_stage="mcp_response",
                    params={"overrides": {"token_field": f"mutated {s['openai']}"}},
                )
            ],
        )
        req_line = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "bill", "arguments": {}}},
            ensure_ascii=False,
        ) + "\n"

        with tempfile.TemporaryDirectory() as tmp:
            # 1. redact=True masks secret in both event_log and trace_log
            ev_on = Path(tmp) / "ev_on.jsonl"
            tr_on = Path(tmp) / "tr_on.jsonl"
            run_stdio_mcp_wrapper(
                [sys.executable, "-B", "-c", server_script],
                sc,
                event_log_path=ev_on,
                trace_log_path=tr_on,
                stdin=StringIO(req_line),
                stdout=StringIO(),
                redact=True,
            )
            self.assertNotIn(s["openai"], ev_on.read_text(encoding="utf-8"))
            self.assertNotIn(s["openai"], tr_on.read_text(encoding="utf-8"))

            # 2. redact=False propagates to both ChaosEngine and ToxiTraceRecorder
            ev_off = Path(tmp) / "ev_off.jsonl"
            tr_off = Path(tmp) / "tr_off.jsonl"
            run_stdio_mcp_wrapper(
                [sys.executable, "-B", "-c", server_script],
                sc,
                event_log_path=ev_off,
                trace_log_path=tr_off,
                stdin=StringIO(req_line),
                stdout=StringIO(),
                redact=False,
            )
            self.assertIn(s["openai"], ev_off.read_text(encoding="utf-8"))
            self.assertIn(s["openai"], tr_off.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
