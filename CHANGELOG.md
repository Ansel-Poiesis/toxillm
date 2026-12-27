# Changelog

All notable changes to ToxiLLM are documented in this file.

## [3.0.0] - 2026-12-27

### Added
- **Multi-protocol v3.0 & Google Gemini native support**: Full proxy, streaming SSE, VCR record/replay, and SDK (`server.gemini_base_url`) support for `/v1beta/models/{model}:generateContent` and `:streamGenerateContent?alt=sse`, alongside OpenAI Chat Completions, OpenAI Responses API, and Anthropic Messages API.
- **Reasoning-safe lossless envelope & WHATWG SSE parser (`toxillm/protocols.py`)**: Incremental `O(N)` multi-line `data:` / `event:` / `id:` / `retry:` / keepalive comment parser preserving Anthropic `thinking` + `signature` / `redacted_thinking`, OpenAI Responses `encrypted_content`, and Gemini `thought` / `thoughtSignature` across semantic rewrites, plus protocol-native `corrupt_tail`, `ghost_empty`, and `dangling_tool_call` sabotage modes.
- **Three new built-in fault injectors (7 → 10 total) with OWASP ASI & MCP taxonomy tags**:
  - `reasoning_split` (`ASI01, ASI09 · MCP08`): thinking-vs-answer contradiction, thinking signature strip/corrupt, and hidden reasoning override smuggling.
  - `mcp_supply_chain` (`ASI04, ASI03 · MCP03, MCP04, MCP06`): MCP 2025-06-18 Rug-Pull with `notifications/tools/list_changed`, `inputSchema` parameter poisoning, safe annotation spoofing, cross-server shadow tool injection/hijacking, and `structuredContent` visual/machine split.
  - `context_bleed` (`ASI06, ASI07 · MCP01, MCP07`): cross-tenant confidential memo injection, revoked legacy policy injection, and system prompt echo across LLM and MCP (`tools/call`, `resources/read`, `prompts/get`) surfaces.
- **MCP 2025-06-18 full-surface interception & hardened stdio MITM**: Supports `tools/*`, `resources/*`, `prompts/*`, `elicitation/create`, `sampling/createMessage`, JSON-RPC 2.0 batch arrays, `Mcp-Protocol-Version` negotiation, `notifications/cancelled` tracking, bounded TTL-evicting pending-request registry, and fast hung-child teardown.
- **Zero-trust security hardening (`toxillm/redaction.py`, `toxillm/proxy.py`, `toxillm/mcp_server.py`)**:
  - Default-on 7-channel credential redaction across VCR cassettes, event JSONL, session traces, JSON/HTML/JUnit/SARIF reports, and control-plane APIs (`--no-redact` opt-out for isolated debugging).
  - Non-loopback fail-closed startup (exit code 2 without `--control-token` or explicit `--allow-insecure-remote`).
  - Control-plane DNS-rebinding `Host` allowlist & `Origin` CSRF guard (blocking `Origin: null` and cross-origin/cross-port requests), plus strict zero-CDN CSP & `X-Frame-Options: DENY` headers.
  - Static stdlib regex AST ReDoS guard rejecting nested quantifiers, quantified alternations/lookarounds, backreferences, and oversized patterns.
  - Upstream SSRF protection (`http`/`https`-only URLs, `follow_redirects=False`), 10 MiB request body cap (HTTP 413), and symlink-safe `TOXILLM_ALLOWED_ROOT` workspace sandbox on `toxillm mcp`.
- **SARIF 2.1.0, Visual Diff HTML & Resilience Ratchet (`toxillm/reporter.py`, `toxillm/cli.py`)**:
  - Automatic `resilience_report.sarif.json` export with OWASP ASI/MCP tags for GitHub Code Scanning.
  - `toxillm diff-reports --html-out` exporting offline single-file Visual Diff HTML with `PASS`/`WARN`/`BLOCK` verdict banners, target score delta swimlanes, `REGRESSED`/`FIXED` triage cards, and PR Markdown export.
  - `toxillm ratchet` CI gate enforcing zero regressions, zero coverage gaps, and zero score drops with atomic `--update` baseline promotion.
- **Unified UI 3.0 (`toxillm/report_ui/tokens.css`, `audit.css`, `audit.js`, `toxillm/ui.py`)**:
  - Shared `oklch` dual-theme design tokens across Live Chaos Workbench 3.0, Offline Audit Report 3.0, and Visual Diff HTML.
  - Live Workbench 3.0 adds 1-click Live Probe bar (`POST /_toxi/probe`), SSE live event streaming (`GET /_toxi/stream`), live rule CRUD + 50-step Undo, OWASP coverage bar, and VCR cassette inspector.
  - Audit Report 3.0 adds Smart JSON Diff field folding, `O(N)` large-payload diff guard, side-by-side diff toggle, and 3-state local human review workflow (`pending` / `confirmed` / `waived`) with 50-step Ctrl+Z Undo.
- **Ecosystem interop upgrades**: DriftRadar v3.0 native `invariants.v1.json` compiler (`witness_values`, `condition_expr`, `code_aliases`, `yaml_keys`, `canonical_coord`) and CiteFlow v3.1 canonical coordinate spoofing (`#p4:T1:R2C3`).
- **4-matrix cross-platform CI**: GitHub Actions workflow expanded to `ubuntu-latest` (Python 3.11, 3.12), `windows-latest` (Python 3.12), and an isolated `minimal-wheel-smoke` job verifying zero-optional-dependency wheel installation and CLI gates.

### Verified Engineering Metrics
- Automated suite expanded from 63 to **202 unittest tests** plus `--strict-markers` `pytest11` live plugin verification.
- Pure-Python wheel (`toxillm-3.0.0-py3-none-any.whl`): **236.6 KB** (69 files, zero native extensions).

## [2.1.0] - 2026-12-25

### Added
- **Stateful sequence scheduling** on `FaultRule` (`on_calls`, `after_calls`, `max_triggers`) plus live per-rule `matched_calls` / `triggered_calls` telemetry for retry-idempotency drills and MCP Rug-Pull attacks.
- **Third-party fault plugin auto-discovery** via standard Python `importlib.metadata.entry_points(group="toxillm.faults")` with isolated error capture (`FaultRegistry.plugin_errors`).
- **Zero-build Live Observer UI (`GET /_toxi/ui` and `/_chaos/ui`)** plus `PATCH /_toxi/rules/{rule_id}` live rule hot-toggling (preserving sequence counters), client-side LCS token-level diff highlighting, light/dark themes, and `--control-token` prompt support.
- **Offline token-level inline Diff highlighting (`<del>` / `<ins>`)** in single-file HTML resilience audit reports, with light/dark `color-scheme`, `:focus-visible`, `::selection`, `@media print`, live filtered counters, and zero-shift copy buttons.
- Configurable `--upstream-timeout` (default `300s` for reasoning models) and `--max-events` (default `10,000` bounded memory ring buffer).
- `toxillm cassette-info --compact` for atomic JSONL compaction and crash recovery visibility.
- Bilingual GitHub showcase (`README.md` + `README.en.md`), dual-theme hero banners, real UI/report previews, and community templates.

### Changed
- **53.5% faster CLI cold startup** (516 ms -> 240 ms) via PEP 562 lazy package exports (`toxillm/__init__.py`) and lazy subcommand imports in `toxillm/cli.py`.
- **17.9x faster VCR cassette writes** (`O(N^2)` full rewrite -> `O(1)` JSONL append) with automatic truncated-tail crash recovery and explicit atomic `compact()` (`tmp + fsync + os.replace`).
- Hot-path proxy and MCP interceptors reuse cached stateless fault instances (`FaultRegistry.get_instance`).
- Pass-2 `tool_calls` matching isolated via `only_tool_rules=True` and `exclude_rule_ids` so stateful rules are never double-counted.
- `DELETE /_toxi/events` clears audit events without wiping sequence counters, while `POST /_toxi/reset` resets both.

## [2.0.0] - 2026-12-25

### Added
- Standalone `ToxiLLM` (`toxillm`) package & CLI with thin backward-compatible `chaos_llm` shim.
- Seven strongly-typed semantic & protocol betrayal fault injectors (`unit_scale_lie`, `schema_nonsense`, `citation_spoof`, `tool_poison`, `tool_arg_drop`, `stream_sabotage`, `polarity_flip`) validated with Pydantic `extra="forbid"`.
- Multi-protocol reverse proxy supporting OpenAI Chat Completions, OpenAI Responses API, Anthropic Messages API, and MCP Streamable HTTP 2025-03-26 (`POST`/`GET`/`DELETE /mcp`, `initialize`, `ping`, `202 Accepted` on notifications, `Mcp-Session-Id`).
- Dual-mode streaming engine enabling semantic rewriting on `stream=True` and zero-buffer live truncation.
- Full-duplex async `stdio` MCP MITM (`toxillm mcp-wrap`) with dedicated `stderr` draining thread and non-blocking server notification passthrough.
- VCR offline cassette recording/replay, live `ToxiTraceRecorder`, Python SDK (`ToxiServer`, `toxi_session`, `GuardrailSuite`), optional `pytest11` plugin (`--strict-markers` compliant), bundled zero-key demos (`demo`, `run-harness`, `sql-drill`), `validate`, `diff-reports`, and `compile-invariants`.
