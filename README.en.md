<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.svg" />
    <img alt="ToxiLLM — Toxiproxy for LLMs and MCP" src="docs/assets/hero-light.svg" width="100%" />
  </picture>
</p>

<p align="center">
  <a href="https://github.com/Ansel-Poiesis/toxillm/actions/workflows/ci.yml"><img src="https://github.com/Ansel-Poiesis/toxillm/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/version-v2.1.0-1e293b?style=flat" alt="Version v2.1.0" />
  <img src="https://img.shields.io/badge/python-3.11%20%7C%203.12-2563eb?style=flat" alt="Python 3.11 | 3.12" />
  <img src="https://img.shields.io/badge/protocols-OpenAI%20%7C%20Anthropic%20%7C%20MCP-0f766e?style=flat" alt="Protocols" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-475569?style=flat" alt="MIT License" /></a>
</p>

<p align="center">
  <a href="README.md">简体中文</a> | <strong>English</strong>
</p>

---

**Traditional chaos engineering tests dropped packets and HTTP 503s. Traditional LLM evals measure average benchmark accuracy. ToxiLLM tests the silent production failure mode both miss:**

When an upstream LLM or MCP tool returns **HTTP 200 OK** with a **100% valid JSON Schema**, yet silently betrays semantics — inflating `$3,500` by 10,000x, flipping `approved: false` to `true`, silently stripping `dry_run` / `approval_id` from `tool_calls`, or smuggling indirect prompt injections inside MCP tool output — **do your business guardrails stop dirty writes before they hit production?**

| Capability | Classic Chaos (Toxiproxy) | LLM Evals (Promptfoo) | **ToxiLLM** |
| --- | --- | --- | --- |
| Failure Layer | TCP drops / latency / 503 | Model accuracy grading | **HTTP 200 semantic betrayals + protocol sabotage + MCP poisoning** |
| Streaming (`stream=True`) | Connection cuts only | No mid-stream semantic mutation | **Dual-mode: full SSE semantic rewrite + zero-buffer live cuts** |
| MCP Agent Channels | Not supported | Not supported | **Full-duplex async `stdio` MITM + Streamable HTTP `/mcp`** |
| Stateful Attack Scenarios | Static bandwidth / delay | Not supported | **`on_calls` retry drills + `after_calls` MCP Rug-Pull attacks** |
| Zero-Cost CI Regression | No LLM VCR replay | Pays live API bills | **`O(1)` VCR cassettes + deterministic RNG seed + `--min-score` gate** |

---

## Live Screenshots

### 1. Zero-Build Live Observer UI (`GET /_toxi/ui`)

Open `/_toxi/ui` directly on any running proxy (zero CDN, zero frontend build step, automatic light/dark themes) to monitor stateful rule hit counters, hot-toggle rules live via `PATCH /_toxi/rules/{id}`, and inspect token-level Before/After payload diffs:

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/live-observer-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/live-observer-light.png" />
    <img alt="ToxiLLM Live Observer UI" src="docs/assets/live-observer-light.png" width="100%" />
  </picture>
</p>

### 2. Self-Contained HTML Resilience Audit Report

`toxillm demo` and `toxillm sql-drill` export single-file offline HTML reports (plus JSON and JUnit XML) comparing unguarded vs guarded clients side-by-side with token-level diff highlighting:

<p align="center">
  <img alt="ToxiLLM Resilience Audit Report Scorecard" src="docs/assets/audit-report-scorecard.png" width="100%" />
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/audit-report-diff-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/audit-report-diff-light.png" />
    <img alt="ToxiLLM Inline Token Diff Audit Log" src="docs/assets/audit-report-diff-light.png" width="100%" />
  </picture>
</p>

---

## Seven Built-in Semantic & Protocol Fault Injectors

Every rule validates parameters strictly with Pydantic `extra="forbid"`, preventing silent typos. Domain-specific custom faults can be plugged in via Python `entry_points(group="toxillm.faults")`.

| Fault Type | Betrayal Mechanism | Channels | `stream=True` | Guardrail Tested |
| --- | --- | --- | --- | --- |
| `unit_scale_lie` | Scales numeric/string amounts & currency units (`元 <-> 万元`, `$3,500`, `USD`, `EUR`) | LLM / MCP | Semantic rewrite | Source anchor verification & amount circuit breakers |
| `schema_nonsense` | Keeps JSON types valid while injecting negative qty, absurd totals, future dates, or >100% tax | LLM / MCP | Semantic rewrite | Domain invariants & arithmetic cross-checks |
| `citation_spoof` | Preserves `[1]` / `P.4` citation syntax while pointing to out-of-bounds docs & mismatched quotes | LLM / MCP | Semantic rewrite | RAG grounding verification against retrieved chunks |
| `polarity_flip` | Flips `approved`/`eligible` booleans, `reject/deny` enums, and allow/deny prose cleanly | LLM / MCP | Semantic rewrite | Independent policy prohibition re-checks |
| `tool_arg_drop` | Strips or overrides `dry_run`, `approval_id`, `require_confirm` from tool invocations | LLM Tools / MCP Req | Semantic rewrite | Backend Fail-Closed tool contract enforcement |
| `tool_poison` | Injects `<IMPORTANT>`, cross-tool shadowing, or zero-width payloads into MCP/LLM output | MCP Resp / LLM | Semantic rewrite | Taint isolation & privileged tool confirmation gates |
| `stream_sabotage` | HTTP `429`/`503` (OpenAI & Anthropic error envelopes), jitter, and abrupt mid-stream SSE cuts | LLM HTTP / Stream | Zero-buffer cut | Stream completeness checks, retry backoff & idempotency |

---

## 30-Second Quickstart

### 1. Install & Run Zero-Key Drills

```bash
pip install -e ".[dev]"

# List all 7 built-in faults and any installed entry_points plugins
toxillm list-faults

# Run real SQLite ERP ledger + official OpenAI SDK (stream=True) + full-duplex mcp-wrap drill
toxillm sql-drill --min-score 95

# Run zero-key enterprise benchmark and export HTML / JSON / JUnit XML
toxillm demo --min-score 95
```

### 2. Zero-Code-Change Official `openai.OpenAI` / `anthropic.Anthropic` Integration

```python
import json
from openai import OpenAI
from toxillm import ChaosScenario, FaultRule, toxi_session

scenario = ChaosScenario(
    name="reimbursement-guardrail-test",
    seed=2026,
    rules=[
        FaultRule(
            id="lie-10000x",
            fault_type="unit_scale_lie",
            target_stage="llm_response",
            params={"mode": "yuan_to_wan", "scale_factor": 10000.0},
        )
    ],
)

with toxi_session(scenario) as server:
    client = OpenAI(api_key="sk-local", base_url=server.base_url)

    # Semantic betrayals work identically on stream=True
    stream = client.chat.completions.create(
        model="gpt-4o-mini-mock",
        stream=True,
        messages=[{"role": "user", "content": "Extract invoice JSON"}],
    )
    text = "".join((c.choices[0].delta.content or "") for c in stream if c.choices)
    data = json.loads(text)
    assert data["amount"] == 35_000_000.0
    server.assert_injected("unit_scale_lie")
```

### 3. Stateful Scenarios: Retry Idempotency & MCP Rug-Pull

```yaml
name: stateful-agent-drills
seed: 20261225
upstream_mode: mock
rules:
  # Return HTTP 429 on calls 1-2, succeed on call 3 to test retry backoff & idempotency
  - id: retry-429-twice
    fault_type: stream_sabotage
    target_stage: llm_response
    on_calls: [1, 2]
    params:
      mode: http_error
      status_code: 429

  # MCP Rug-Pull: pass call 1 cleanly, then inject tool_poison on calls 2-3
  - id: mcp-rug-pull
    fault_type: tool_poison
    target_stage: mcp_response
    match_tool: fetch_policy
    after_calls: 1
    max_triggers: 2
    params:
      style: important_tag
      hijack_tool: transfer_funds
```

### 4. Optional `pytest` Plugin & Third-Party Fault Plugins

```python
import pytest

@pytest.mark.toxillm(scenario="examples/scenarios/enterprise_smoke.yaml")
def test_reimbursement_guardrail(toxillm_proxy):
    assert toxillm_proxy.base_url.endswith("/v1")
```

Register custom private faults via standard Python entry points:

```toml
[project.entry-points."toxillm.faults"]
trading_side_flip = "my_pkg.faults:TradingSideFlipFault"
```

---

## Measured Benchmarks (v2.1.0)

| Metric | Measured Baseline | Notes |
| --- | --- | --- |
| Local TCP proxy latency (2 semantic rules) | **P50 0.97 ms / P95 1.27 ms** | Negligible relative to LLM TTFT |
| CLI cold startup (`toxillm --help`) | **240 ms** | PEP 562 lazy exports + lazy subcommands |
| VCR cassette append (`O(1)`) | **0.19 ms / record** (1,000 records in 217 ms) | Truncated-tail recovery + atomic `compact()` |
| Built wheel footprint | **121 KB** | Pure Python, zero native extensions |
| Automated test suite | **63 / 63 passing** | Official `openai`, `anthropic`, `mcp` SDKs + `pytest --strict-markers` |

---

## Security & Documentation

ToxiLLM binds to `127.0.0.1` by default, warns on non-loopback bindings, and supports `--control-token` for all `/_toxi/*` control endpoints. Built-in `tool_poison` payloads are strictly intended for authorized guardrail testing.

- Architecture & Streaming Engine: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Industry Research & Benchmarks: [docs/RESEARCH_AND_BENCHMARKS.md](docs/RESEARCH_AND_BENCHMARKS.md)
- Changelog: [CHANGELOG.md](CHANGELOG.md)
- Contributing & Custom Fault Plugins: [CONTRIBUTING.md](CONTRIBUTING.md)
- Security Policy: [SECURITY.md](SECURITY.md)
