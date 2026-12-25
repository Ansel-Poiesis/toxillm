# ToxiLLM · Development & Agent Guide

**ToxiLLM** (formerly `ChaosLLM`) is a lightweight, deterministic semantic betrayal chaos proxy and guardrail drill harness for LLM & MCP systems (*Toxiproxy for LLMs & MCP*).

## Core Engineering Principles

1. **Test downstream guardrails and blast radius, not model intelligence**: Focus on HTTP 200, schema-valid responses carrying silent semantic betrayals (unit magnitude tampering, absurd business invariants, groundless citations, dropped safety tool arguments, MCP indirect prompt injection, and truncated SSE streams).
2. **Strict typed fault parameters & reproducibility**: Every built-in fault injector validates `FaultRule.params` via a `StrictFaultParams(extra="forbid")` Pydantic model so typos fail fast instead of silently no-oping. All probabilistic draws use an isolated seeded `random.Random(seed)`.
3. **True streaming & multi-protocol parity**: Support OpenAI Chat Completions (`/v1/chat/completions`), OpenAI Responses (`/v1/responses`), Anthropic Messages (`/v1/messages`), full-duplex async `stdio` MCP MITM (`toxillm mcp-wrap`), and Streamable HTTP MCP (`/mcp`), ensuring semantic faults fire on both `stream=False` and `stream=True`.
4. **Zero-cost offline CI**: Provide atomic JSONL `VCRCassette` record/replay, real proxy traffic JSONL recording, `ToxiServer` / `GuardrailSuite` Python SDK, JUnit XML export, and a zero-hard-dependency `pytest11` plugin.
5. **Defensive security boundary**: Default bind is `127.0.0.1`; non-loopback binds emit a security warning and support `--control-token` for `/_toxi/*` control APIs. Poisoning templates exist solely for authorized defensive guardrail verification.

## Common Commands

```bash
# Run full unit + real OpenAI SDK + SQLite ERP drill test suite
python -B -X utf8 -m unittest discover -s tests -v

# List built-in fault injectors
toxillm list-faults

# Scaffold toxillm.yaml + starter test in any project
toxillm init .

# Run real SQLite ERP ledger + official OpenAI SDK (stream=True) + full-duplex mcp-wrap drill
toxillm sql-drill --min-score 95

# Run enterprise reimbursement comparison demo (JSON / HTML / JUnit XML / trace)
toxillm demo --min-score 95

# Run real OpenAI SDK + Streamable HTTP MCP black-box harness
toxillm run-harness --min-score 95

# Start read-only stdio MCP Server
toxillm mcp

# Verify sdist & wheel packaging
python -B -X utf8 -m build --no-isolation
```

## Release Hygiene

- Never commit `.runtime/`, `.references/`, `dist/`, `build/`, `*.egg-info/`, or real API keys.
- Maintain backward compatibility for `chaos_llm/` shims and the `invariants.v1.json` / `chaos-trace.v1.jsonl` JSON contracts.
