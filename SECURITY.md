# Security Policy

## Responsible & Authorized Use

ToxiLLM includes defensive adversarial test injectors (such as `tool_poison`, `tool_arg_drop`, `polarity_flip`, `reasoning_split`, `mcp_supply_chain`, and `context_bleed`) designed strictly for:

- Testing your own AI applications, LLM guardrails, reasoning-model pipelines, and MCP servers in authorized development, staging, and CI environments.
- Validating fail-closed tool contracts, prompt-injection taint boundaries, multi-tenant isolation, and business-invariant checks before production deployment.

Do **not** deploy ToxiLLM against third-party services or systems without explicit authorization.

## Security Guarantees & Hardening Defaults (v3.0.0)

- **Default-on 7-channel credential redaction (`toxillm/redaction.py`)**: All persistence and observation surfaces — VCR cassettes, event JSONL logs, session traces, JSON/HTML/JUnit/SARIF reports, and Live Control Plane APIs — automatically redact API keys (OpenAI, Anthropic, Gemini, GitHub, AWS, Slack, Stripe), JWTs, PEM private keys, `Authorization` / `Cookie` / `X-Toxi-Token` / `x-api-key` / `x-goog-api-key` headers, embedded URL credentials, and sensitive JSON/KV fields into deterministic, idempotent `[REDACTED:<kind>:<hash6>]` placeholders, while scrubbing host home paths from API responses. (`--no-redact` is strictly opt-in for isolated offline debugging.)
- **Zero-trust non-loopback fail-closed**: `toxillm proxy` binds to `127.0.0.1` by default. Binding to any non-loopback address (`0.0.0.0` or external interface) **exits immediately with code 2** unless `--control-token <secret>` (or `TOXILLM_CONTROL_TOKEN`) is configured — verified in constant time via `hmac.compare_digest` against `X-Toxi-Token` or `Authorization: Bearer` — or explicitly overridden with `--allow-insecure-remote`.
- **DNS-rebinding & CSRF guard on control plane**: Unauthenticated `/_toxi/*` and `/_chaos/*` endpoints validate both the `Host` header (strictly local loopback hosts) and browser `Origin` (rejecting `Origin: null`, foreign hosts, and port mismatches with HTTP `403`). The Live Workbench UI serves `Content-Security-Policy` (zero external CDN), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.
- **Static AST ReDoS guard**: User-supplied rule regular expressions are parsed and audited at the Python stdlib regex AST level before compilation, rejecting nested quantifiers, quantified alternations, quantified lookarounds, backreferences, excessive consecutive unbounded repeats, and overly long patterns (>256 chars).
- **SSRF protection & resource bounds**: Upstream LLM and MCP forwarding accepts only `http://` / `https://` URLs and sets `follow_redirects=False` to block HTTP `3xx` redirect SSRF pivots. Incoming JSON bodies are capped at 10 MiB (HTTP `413`), and in-memory event telemetry uses a bounded ring buffer (`--max-events`, default `10,000`).
- **MCP workspace sandbox (`TOXILLM_ALLOWED_ROOT`)**: File-reading tools exposed by the read-only `toxillm mcp` server (such as `chaos_compile_invariants`) enforce symlink-safe `Path.resolve()` confinement inside `TOXILLM_ALLOWED_ROOT` (defaulting to the current working directory) and reject any traversal outside the root.

## Reporting a Vulnerability

If you discover a security issue in ToxiLLM itself (for example, control-plane auth/CSRF bypass, redaction bypass, sandbox traversal, SSRF, or unsafe deserialization):

1. Please open a private security advisory via GitHub Security Advisories on `https://github.com/Ansel-Poiesis/toxillm/security/advisories/new`.
2. Include a minimal reproduction script, Python version, and affected endpoint or CLI command.
3. Please avoid disclosing unpatched vulnerabilities in public issues before a fix is released.
