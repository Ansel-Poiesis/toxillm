# Changelog

All notable changes to ToxiLLM are documented in this file.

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
