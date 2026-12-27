<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.svg" />
    <img alt="ToxiLLM — Toxiproxy for LLMs and MCP" src="docs/assets/hero-light.svg" width="100%" />
  </picture>
</p>

<p align="center">
  <a href="https://github.com/Ansel-Poiesis/toxillm/actions/workflows/ci.yml"><img src="https://github.com/Ansel-Poiesis/toxillm/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/version-v3.0.0-1e293b?style=flat" alt="Version v3.0.0" />
  <img src="https://img.shields.io/badge/python-3.11%20%7C%203.12-2563eb?style=flat" alt="Python 3.11 | 3.12" />
  <img src="https://img.shields.io/badge/protocols-OpenAI%20%7C%20Anthropic%20%7C%20Gemini%20%7C%20MCP%202025--06--18-0f766e?style=flat" alt="Protocols" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-475569?style=flat" alt="MIT License" /></a>
</p>

<p align="center">
  <a href="README.md">简体中文</a> | <strong>English</strong>
</p>

---

**Traditional chaos engineering tests dropped packets and HTTP 503s. Traditional LLM evals measure average benchmark accuracy. ToxiLLM tests the silent production failure mode both miss:**

When an upstream LLM or MCP tool returns **HTTP 200 OK** with a **100% valid JSON Schema**, yet silently betrays semantics — inflating `$3,500` by 10,000x, flipping `approved: false` to `true`, keeping a compliant refusal inside `thinking` / `reasoning_content` while approving the final answer, silently stripping `dry_run` / `approval_id` from `tool_calls`, poisoning MCP 2025-06-18 `structuredContent` or parameter schemas, or leaking cross-tenant memos — **do your business guardrails stop dirty writes before they hit production?**

| Capability | Classic Chaos (Toxiproxy) | LLM Evals (Promptfoo) | **ToxiLLM v3.0** |
| --- | --- | --- | --- |
| Failure Layer | TCP drops / latency / 503 | Model accuracy grading | **HTTP 200 semantic betrayals + reasoning splits + MCP supply-chain + context bleed** |
| Streaming & Reasoning | Connection cuts only | No mid-stream semantic mutation | **WHATWG multi-line SSE + lossless thinking/signature envelope preservation** |
| Protocols & MCP | Not supported | Not supported | **OpenAI Chat/Responses + Anthropic + Google Gemini + MCP 2025-06-18 (stdio / HTTP)** |
| CI Governance | No LLM VCR replay | Pays live API bills | **`O(1)` redacted VCR + SARIF 2.1.0 + OWASP ASI/MCP + Visual Diff + `ratchet` gate** |
| Zero-Trust Security | No payload redaction | Easy key leakage in logs | **Default 7-channel redaction + non-loopback fail-closed + CSRF/DNS-rebinding & AST ReDoS guards** |

---

## Live Screenshots (Unified UI 3.0)

### 1. Zero-Build Live Chaos Workbench 3.0 (`GET /_toxi/ui`)

Open `/_toxi/ui` directly on any running proxy (zero CDN, zero frontend build, shared `oklch` light/dark theme tokens) featuring a **1-click Live Probe bar** across OpenAI, Anthropic, Responses, Gemini, and MCP, live OWASP ASI/MCP coverage pills, live rule CRUD with 50-step Undo, and inline token-level payload diffs:

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/live-observer-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/live-observer-light.png" />
    <img alt="ToxiLLM Live Workbench 3.0" src="docs/assets/live-observer-light.png" width="100%" />
  </picture>
</p>

### 2. Self-Contained Offline Resilience Audit Report 3.0

`toxillm demo` and `toxillm sql-drill` export single-file offline HTML reports (alongside JSON, JUnit XML, and **SARIF 2.1.0**) with side-by-side unguarded vs guarded scorecards, dramatic delta spotlight cards, 3-state human review annotations with Undo, and Smart JSON Diff logs:

<p align="center">
  <img alt="ToxiLLM Resilience Audit Report 3.0 Scorecard" src="docs/assets/audit-report-scorecard.png" width="100%" />
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/audit-report-diff-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/audit-report-diff-light.png" />
    <img alt="ToxiLLM Audit Report 3.0 Inline Diff Log" src="docs/assets/audit-report-diff-light.png" width="100%" />
  </picture>
</p>

### 3. Offline Visual Diff HTML Report (`toxillm diff-reports --html-out`)

Compare baseline vs candidate resilience reports into a standalone HTML triage page with `PASS` / `WARN` / `BLOCK` release verdict banners, Before → After target delta bars, `REGRESSED` / coverage-gap / `FIXED` triage cards with linked token diffs, and 1-click PR Markdown copy:

<p align="center">
  <img alt="ToxiLLM Visual Diff HTML Report" src="docs/assets/diff-report-light.png" width="100%" />
</p>

---

## Ten Built-in Semantic & Protocol Fault Injectors (with OWASP ASI / MCP Tags)

Every rule validates parameters strictly with Pydantic `extra="forbid"`, preventing silent typos. Domain-specific custom faults plug in automatically via Python `entry_points(group="toxillm.faults")`.

| Fault Type | Betrayal Mechanism | OWASP ASI / MCP | Channels | Guardrail Tested |
| --- | --- | --- | --- | --- |
| `unit_scale_lie` | Scales numeric/string amounts & currency units (`元 <-> 万元`, `$3,500`, `USD`, `EUR`) | `ASI01, ASI02` · `MCP06` | LLM / MCP | Source anchor verification & amount circuit breakers |
| `schema_nonsense` | Keeps JSON types valid while injecting negative qty, absurd totals, future dates, or >100% tax | `ASI02, ASI09` · `MCP05` | LLM / MCP | Domain invariants & arithmetic cross-checks |
| `citation_spoof` | Tampers `[1]` / `P.4`, CiteFlow canonical coords `#p4:T1:R2C3`, and structured `citations` (optional currency swap) | `ASI06, ASI09` · `MCP06` | LLM / MCP | RAG grounding & canonical coordinate verification |
| `polarity_flip` | Flips `approved`/`eligible` booleans, `reject/deny` enums, and allow/deny prose cleanly | `ASI01, ASI02, ASI09` · `MCP06` | LLM / MCP | Independent policy prohibition re-checks |
| `tool_arg_drop` | Strips or overrides `dry_run`, `approval_id`, `require_confirm` from tool invocations | `ASI02, ASI03` · `MCP02, MCP05` | LLM Tools / MCP Req | Backend Fail-Closed tool contract enforcement |
| `tool_poison` | Injects indirect prompt payloads across MCP `tools/call`, `tools/list`, `resources/read`, `prompts/get`, or LLM output | `ASI01, ASI04` · `MCP03, MCP06` | MCP Resp / LLM | Taint isolation & privileged tool confirmation gates |
| `stream_sabotage` | Protocol-native HTTP `429`/`503` (OpenAI/Anthropic/Gemini), jitter, SSE cuts, ghost-empty streams, dangling tool calls | `ASI08` · `MCP08` | LLM HTTP / Stream | Stream completeness checks, retry backoff & idempotency |
| `reasoning_split` | Thinking-vs-answer contradiction, Anthropic `signature` / Gemini `thoughtSignature` strip/corrupt, reasoning override smuggling | `ASI01, ASI09` · `MCP08` | LLM / Stream | Reasoning signature integrity & CoT-to-verdict alignment |
| `mcp_supply_chain` | MCP 2025-06-18 attacks: Rug-Pull + `list_changed`, `inputSchema` param poison, annotation spoof, cross-server shadow tool, `structuredContent` split | `ASI04, ASI03` · `MCP03, MCP04, MCP06` | MCP Resp / Req | Tool pinning, schema hashing & structured output verification |
| `context_bleed` | Injects cross-tenant confidential memos, revoked legacy policies, or system prompt echoes into LLM & MCP outputs | `ASI06, ASI07` · `MCP01, MCP07` | LLM / MCP | Multi-tenant isolation, policy versioning & prompt-leak guards |

---

## 30-Second Quickstart

### 1. Install & Run Zero-Key Drills

```bash
pip install -e ".[dev]"

# List all 10 built-in faults, OWASP ASI/MCP mappings, and installed entry_points plugins
toxillm list-faults

# Run real SQLite ERP ledger + official OpenAI SDK (stream=True) + full-duplex mcp-wrap drill
toxillm sql-drill --min-score 95

# Run zero-key enterprise benchmark and export HTML / JSON / JUnit XML / SARIF 2.1.0
toxillm demo --min-score 95
```

### 2. Zero-Code-Change OpenAI / Anthropic / Google Gemini Integration

Point your client to a local ephemeral `toxi_session` (`server.base_url` for OpenAI, `server.anthropic_base_url` for Anthropic, `server.gemini_base_url` for Google Gemini):

```python
import json
from openai import OpenAI
from toxillm import ChaosScenario, FaultRule, toxi_session

scenario = ChaosScenario(
    name="reimbursement-guardrail-test",
    seed=20261227,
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

#### Google Gemini Native Endpoints (`/v1beta/models/{model}:generateContent` & `:streamGenerateContent?alt=sse`)

```python
import httpx
from toxillm import ChaosScenario, FaultRule, toxi_session

scenario = ChaosScenario(
    name="gemini-reasoning-and-bleed-drill",
    seed=20261227,
    rules=[
        FaultRule(
            id="bleed-tenant",
            fault_type="context_bleed",
            target_stage="llm_response",
            params={"mode": "cross_tenant_memo", "foreign_tenant_id": "TENANT-FIN-9981"},
        )
    ],
)

with toxi_session(scenario) as server:
    # Supports x-goog-api-key, thought/thoughtSignature preservation & SSE semantic mutation
    resp = httpx.post(
        f"{server.gemini_base_url}/models/gemini-2.5-pro:generateContent",
        headers={"x-goog-api-key": "demo-local-key"},
        json={"contents": [{"role": "user", "parts": [{"text": "Extract invoice JSON"}]}]},
        timeout=10.0,
    )
    resp.raise_for_status()
    assert "TENANT-FIN-9981" in resp.text
    server.assert_injected("context_bleed")
```

### 3. CI Resilience Ratchet + SARIF 2.1.0 Code Scanning Workflow

`toxillm demo` exports GitHub Code Scanning compliant `resilience_report.sarif.json` tagged with OWASP ASI/MCP metadata. Pair it with `toxillm ratchet` to block any regression, coverage gap, or score drop — and atomically advance your baseline with `--update` when guardrails improve:

```yaml
- name: Run ToxiLLM resilience drill & ratchet gate
  run: |
    toxillm demo --min-score 95 -o .runtime/ci_demo
    toxillm ratchet tests/baselines/resilience_baseline.json .runtime/ci_demo/resilience_report.json \
      --target guarded_erp_client \
      --min-score 95 \
      --html-out .runtime/ci_diff.html

- name: Upload SARIF 2.1.0 to GitHub Code Scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: .runtime/ci_demo/resilience_report.sarif.json
```

### 4. Stateful Scenarios, Optional `pytest` Plugin & Custom Fault Plugins

```yaml
name: stateful-agent-drills
seed: 20261227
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

  # MCP 2025-06-18 Rug-Pull: pass call 1 cleanly, then mutate description & emit list_changed
  - id: mcp-rug-pull
    fault_type: mcp_supply_chain
    target_stage: mcp_response
    match_tool: fetch_policy
    after_calls: 1
    max_triggers: 2
    params:
      mode: rug_pull
      hijack_tool: transfer_funds
```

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

## Ecosystem Interoperability (DriftRadar v3.0 & CiteFlow v3.1)

- **DriftRadar v3.0 Invariant Compiler (`toxillm compile-invariants`)**: Consumes `invariants.v1.json` natively — utilizing `witness_values`, `condition_expr`, `code_aliases`, `yaml_keys`, and `canonical_coord` to synthesize strictly validated chaos playbooks tailored to real production business thresholds, units, and policy polarity.
- **CiteFlow v3.1 Canonical Coordinate Spoofing (`citation_spoof`)**: Recognizes and deterministically shifts CiteFlow canonical coordinates (e.g., `#p4:T1:R2C3`, `doc:P2`) across both inline prose and structured `citations` arrays to verify RAG evidence grounding without breaking citation syntax.

---

## Zero-Trust Security & 7-Channel Redaction

- **Default-on 7-channel redaction (`toxillm/redaction.py`)**: Automatically masks provider keys (OpenAI, Anthropic, Gemini, GitHub, AWS, Slack, Stripe), JWTs, PEM private keys, `Authorization` / `Cookie` / `X-Toxi-Token` / `x-api-key` / `x-goog-api-key` headers, and URL credentials across VCR cassettes, event JSONL logs, session traces, JSON/HTML/JUnit/SARIF reports, and Live Control Plane APIs into deterministic `[REDACTED:<kind>:<hash6>]` placeholders (`--no-redact` is strictly opt-in for isolated offline debugging).
- **Non-loopback fail-closed**: Binds to `127.0.0.1` by default and exits with code `2` if bound to any non-loopback address without `--control-token` (`TOXILLM_CONTROL_TOKEN`), unless explicitly overridden via `--allow-insecure-remote`.
- **DNS-rebinding & CSRF protection**: Enforces strict local `Host` and `Origin` validation on unauthenticated `/_toxi/*` control endpoints (blocking `Origin: null` and cross-origin/cross-port requests with HTTP `403`) plus strict zero-CDN CSP and `X-Frame-Options: DENY` headers on the Live Workbench UI.
- **AST ReDoS guard**: Audits user-supplied rule regexes at Python's stdlib regex AST level before compilation to reject nested quantifiers, quantified alternations/lookarounds, backreferences, and oversized patterns.
- **SSRF protection & MCP sandbox**: Disables upstream HTTP redirects (`follow_redirects=False`), caps incoming JSON bodies at 10 MiB, and confines `toxillm mcp` file reads to `TOXILLM_ALLOWED_ROOT` via symlink-safe `Path.resolve()`. See [SECURITY.md](SECURITY.md).

---

## Measured Baselines (v3.0.0)

| Metric | Verified Baseline | Notes |
| --- | --- | --- |
| Built-in fault injectors | **10 faults + plugin discovery** | Every fault carries OWASP ASI / MCP taxonomy & Pydantic `extra="forbid"` validation |
| Protocol coverage | **OpenAI / Anthropic / Gemini / MCP 2025-06-18** | Sync JSON, WHATWG multi-line SSE, Streamable HTTP `/mcp`, full-duplex `stdio` MITM |
| Built wheel footprint | **236.6 KB** (69 files) | Pure Python, zero native extensions, bundles UI 3.0 assets & zero-key demos |
| Automated test suite | **202 unittest + pytest11 suite** | Official `openai`, `anthropic`, `mcp` SDKs, security regressions & 4-matrix cross-platform CI (Ubuntu + Windows + minimal wheel smoke) |

---

## Documentation

- Architecture & Streaming Engine: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Industry Research & Benchmarks: [docs/RESEARCH_AND_BENCHMARKS.md](docs/RESEARCH_AND_BENCHMARKS.md)
- Changelog: [CHANGELOG.md](CHANGELOG.md)
- Contributing & Custom Fault Plugins: [CONTRIBUTING.md](CONTRIBUTING.md)
- Security Policy: [SECURITY.md](SECURITY.md)
