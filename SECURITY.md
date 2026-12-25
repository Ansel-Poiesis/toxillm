# Security Policy

## Responsible & Authorized Use

ToxiLLM includes defensive adversarial test injectors (such as `tool_poison`, `tool_arg_drop`, and `polarity_flip`) designed strictly for:

- Testing your own AI applications, LLM guardrails, and MCP servers in authorized development, staging, and CI environments.
- Validating fail-closed tool contracts, prompt-injection taint boundaries, and business-invariant checks before production deployment.

Do **not** deploy ToxiLLM against third-party services or systems without explicit authorization.

## Deployment Hardening Defaults

- **Loopback by default**: `toxillm proxy` binds to `127.0.0.1` unless `--host` is explicitly changed.
- **Non-loopback warning**: Binding to `0.0.0.0` or an external interface emits an explicit security warning on startup.
- **Control plane authentication**: Pass `--control-token <secret>` (or `TOXILLM_CONTROL_TOKEN`) to require `X-Toxi-Token` or `Authorization: Bearer` on all `/_toxi/*` and `/_chaos/*` endpoints.

## Reporting a Vulnerability

If you discover a security issue in ToxiLLM itself (for example, control-plane auth bypass, unsafe deserialization, or credential leakage in logs/cassettes):

1. Please open a private security advisory via GitHub Security Advisories on `https://github.com/Ansel-Poiesis/toxillm/security/advisories/new`.
2. Include a minimal reproduction script, Python version, and affected endpoint or CLI command.
3. Please avoid disclosing unpatched vulnerabilities in public issues before a fix is released.
