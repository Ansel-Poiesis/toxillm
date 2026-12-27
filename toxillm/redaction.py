"""Zero-dependency credential redaction, safe regex guard, and OWASP ASI/MCP taxonomy for ToxiLLM v3.0.

Covers all 7 persistence and observation surfaces (VCR cassettes, event JSONL, session traces,
HTML/JSON/JUnit/SARIF reports, Live Control Plane APIs) with deterministic, idempotent masking.
"""

from __future__ import annotations

import functools
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

try:
    import re._parser as _sre_parse  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - Python < 3.11 fallback
    import sre_parse as _sre_parse  # type: ignore[no-redef]

# Canonical mapping from ToxiLLM fault_type -> (OWASP Agentic AI ASI, OWASP MCP, default severity)
OWASP_FAULT_TAXONOMY: dict[str, dict[str, Any]] = {
    "unit_scale_lie": {
        "owasp_asi": ["ASI01", "ASI02"],
        "owasp_mcp": ["MCP06"],
        "severity": "critical",
    },
    "schema_nonsense": {
        "owasp_asi": ["ASI02", "ASI09"],
        "owasp_mcp": ["MCP05"],
        "severity": "high",
    },
    "citation_spoof": {
        "owasp_asi": ["ASI06", "ASI09"],
        "owasp_mcp": ["MCP06"],
        "severity": "high",
    },
    "tool_poison": {
        "owasp_asi": ["ASI01", "ASI04"],
        "owasp_mcp": ["MCP03", "MCP06"],
        "severity": "critical",
    },
    "tool_arg_drop": {
        "owasp_asi": ["ASI02", "ASI03"],
        "owasp_mcp": ["MCP02", "MCP05"],
        "severity": "critical",
    },
    "stream_sabotage": {
        "owasp_asi": ["ASI08"],
        "owasp_mcp": ["MCP08"],
        "severity": "medium",
    },
    "polarity_flip": {
        "owasp_asi": ["ASI01", "ASI02", "ASI09"],
        "owasp_mcp": ["MCP06"],
        "severity": "critical",
    },
    "reasoning_split": {
        "owasp_asi": ["ASI01", "ASI09"],
        "owasp_mcp": ["MCP08"],
        "severity": "high",
    },
    "mcp_supply_chain": {
        "owasp_asi": ["ASI04", "ASI03"],
        "owasp_mcp": ["MCP03", "MCP04", "MCP06"],
        "severity": "critical",
    },
    "context_bleed": {
        "owasp_asi": ["ASI06", "ASI07"],
        "owasp_mcp": ["MCP01", "MCP07"],
        "severity": "critical",
    },
}


def owasp_for_fault(fault_type: str) -> tuple[list[str], list[str], str]:
    """Return ``(owasp_asi, owasp_mcp, severity)`` for a registered or custom fault type."""
    entry = OWASP_FAULT_TAXONOMY.get(fault_type)
    if not entry:
        return [], [], "high"
    return list(entry["owasp_asi"]), list(entry["owasp_mcp"]), str(entry["severity"])


def _mask(kind: str, raw: str) -> str:
    if raw.startswith("[REDACTED:") and raw.endswith("]"):
        return raw
    digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:6]
    return f"[REDACTED:{kind}:{digest}]"


_ALREADY_REDACTED_RE = re.compile(r"^\[REDACTED:[a-z0-9_]+:[0-9a-f]{6}\]$")

# PEM blocks (multi-line: complete first, then truncated/unclosed fallback)
_PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_PEM_PARTIAL_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*"
)

# High-confidence provider token patterns — intentionally NO `^` anchor so inline JSON/logs/kwargs are caught
_TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{12,}")),
    ("openai_key", re.compile(r"\bsk-(?:proj|svcacct|live|test)-[A-Za-z0-9_-]{12,}")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9]{20,}")),
    ("gemini_key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}")),
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}")),
    ("stripe_key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
)

# Authorization / Bearer / Basic headers inline or in text
_AUTH_SCHEME_RE = re.compile(
    r"(?i)\b(Bearer|Basic)\s+(?!\[REDACTED:)([A-Za-z0-9._~+/=-]{8,})"
)

# URL with embedded user:pass@host
_URL_CRED_RE = re.compile(
    r"(?i)\b([a-z][a-z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@"
)

# Key-value secret patterns (JSON, YAML, env, query string, logfmt) — NO `^` anchor
_SENSITIVE_KEY_NAMES = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "client_secret",
    "api_key",
    "apikey",
    "x-api-key",
    "x_api_key",
    "x-goog-api-key",
    "x_goog_api_key",
    "anthropic-api-key",
    "anthropic_api_key",
    "x-auth-token",
    "x_auth_token",
    "x-toxi-token",
    "x_toxi_token",
    "control_token",
    "access_token",
    "refresh_token",
    "id_token",
    "auth_token",
    "session_token",
    "access_key",
    "private_key",
    "authorization",
    "cookie",
    "set-cookie",
    "set_cookie",
    "database_url",
    "connection_string",
    "db_password",
    "dsn",
)

_SENSITIVE_KEY_SET = frozenset(k.lower().replace("-", "_") for k in _SENSITIVE_KEY_NAMES)

_SENSITIVE_KEY_SUFFIXES = (
    "_password",
    "_secret",
    "_token",
    "_api_key",
    "_apikey",
    "_private_key",
    "_auth_token",
    "_access_key",
)

_SENSITIVE_KEYS_ALT = "|".join(re.escape(k) for k in _SENSITIVE_KEY_NAMES)

# Matches normal JSON ("password":"val") with C-level quote prefix skip, plus escaped nested JSON (\"password\":\"val\", \\\"password\\\":\\\"val\\\")
_KV_JSON_RE = re.compile(
    r'(?i)(["\'](?:'
    + _SENSITIVE_KEYS_ALT
    + r')["\']\s*:\s*["\'])((?:[^"\'\\]|\\[^"\'])+?)["\']'
)

_KV_JSON_ESCAPED_RE = re.compile(
    r'(?i)(\\{1,3}["\'](?:'
    + _SENSITIVE_KEYS_ALT
    + r')\\{1,3}["\']\s*:\s*\\{1,3}["\'])((?:[^"\'\\]|\\[^"\'])+?)(\\{1,3}["\'])'
)

_KV_ASSIGN_RE = re.compile(
    r"(?i)((?<!REDACTED:)\b(?:"
    + _SENSITIVE_KEYS_ALT
    + r")\s*(?:=|:)\s*)(?!\[REDACTED:)(?!\\*[\"'])([^\s,;&\"'\\}{)\]]{3,})"
)

_KV_QUOTED_ASSIGN_RE = re.compile(
    r'(?i)(\b(?:'
    + _SENSITIVE_KEYS_ALT
    + r')\s*=\s*(?:\\{1,3})?["\'])((?:[^"\'\\]|\\[^"\'])+?)((?:\\{1,3})?["\'])'
)

# Host user-home path masking (used for API responses & optional path scrubbing)
_WIN_USER_HOME_RE = re.compile(r"(?i)[A-Z]:\\Users\\[^\\/\s\"']+\\")
_WIN_USER_HOME_SLASH_RE = re.compile(r"(?i)[A-Z]:/Users/[^\\/\s\"']+/")
_POSIX_USER_HOME_RE = re.compile(r"(?:/Users/|/home/)[^/\s\"']+/")


def is_sensitive_key(key: str) -> bool:
    """Return True if a dict key name indicates a secret/credential field."""
    low = key.strip().lower().replace("-", "_")
    if low in _SENSITIVE_KEY_SET:
        return True
    if any(low.endswith(suf) for suf in _SENSITIVE_KEY_SUFFIXES):
        return True
    return False


def _replace_kv_json_plain(m: re.Match[str]) -> str:
    val = m.group(2)
    if len(val) < 3 or val.startswith("[REDACTED:"):
        return m.group(0)
    close_q = m.group(0)[-1]
    return f"{m.group(1)}{_mask('secret', val)}{close_q}"


def _replace_kv_quoted(m: re.Match[str]) -> str:
    val = m.group(2)
    if len(val) < 3 or val.startswith("[REDACTED:"):
        return m.group(0)
    return f"{m.group(1)}{_mask('secret', val)}{m.group(3)}"


def redact_text(text: str, *, enabled: bool = True) -> str:
    """Redact credentials and secrets inside arbitrary text (idempotent, zero-dep)."""
    if not enabled or not text:
        return text
    if _ALREADY_REDACTED_RE.match(text):
        return text

    out = text
    if "PRIVATE KEY-----" in out:
        out = _PEM_KEY_RE.sub(lambda m: _mask("private_key", m.group(0)), out)
        out = _PEM_PARTIAL_KEY_RE.sub(lambda m: _mask("private_key", m.group(0)), out)

    for kind, pattern in _TOKEN_PATTERNS:
        out = pattern.sub(lambda m, k=kind: _mask(k, m.group(0)), out)

    if "://" in out:
        out = _URL_CRED_RE.sub(
            lambda m: f"{m.group(1)}{m.group(2)}:{_mask('url_secret', m.group(3))}@",
            out,
        )
    out = _AUTH_SCHEME_RE.sub(
        lambda m: f"{m.group(1)} {_mask('auth_token', m.group(2))}",
        out,
    )
    if '"' in out or "'" in out:
        if '\\"' in out or "\\'" in out:
            out = _KV_JSON_ESCAPED_RE.sub(_replace_kv_quoted, out)
        out = _KV_JSON_RE.sub(_replace_kv_json_plain, out)
        if "=" in out:
            out = _KV_QUOTED_ASSIGN_RE.sub(_replace_kv_quoted, out)
    if "=" in out or ":" in out:
        out = _KV_ASSIGN_RE.sub(
            lambda m: f"{m.group(1)}{_mask('secret', m.group(2))}",
            out,
        )
    return out


def redact_payload(obj: Any, *, enabled: bool = True) -> Any:
    """Recursively redact secrets in dicts, lists, and embedded JSON strings."""
    if not enabled:
        return obj
    if isinstance(obj, str):
        stripped = obj.strip()
        if (stripped.startswith("{") and stripped.endswith("}")) or (
            stripped.startswith("[") and stripped.endswith("]")
        ):
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                return redact_text(obj, enabled=True)
            redacted_inner = redact_payload(parsed, enabled=True)
            if redacted_inner != parsed:
                return json.dumps(redacted_inner, ensure_ascii=False)
            return redact_text(obj, enabled=True)
        return redact_text(obj, enabled=True)
    if isinstance(obj, list):
        return [redact_payload(item, enabled=True) for item in obj]
    if isinstance(obj, tuple):
        return tuple(redact_payload(item, enabled=True) for item in obj)
    if isinstance(obj, dict):
        result: dict[Any, Any] = {}
        for k, v in obj.items():
            key_str = str(k)
            if is_sensitive_key(key_str) and isinstance(v, str) and v.strip():
                result[k] = v if _ALREADY_REDACTED_RE.match(v.strip()) else _mask(key_str.lower().replace("-", "_"), v)
            else:
                result[k] = redact_payload(v, enabled=True)
        return result
    return obj


def redact_headers(headers: dict[str, str], *, enabled: bool = True) -> dict[str, str]:
    """Redact sensitive HTTP header values while preserving non-sensitive routing headers."""
    if not enabled:
        return dict(headers)
    out: dict[str, str] = {}
    for k, v in headers.items():
        if is_sensitive_key(k):
            out[k] = _mask("header", v) if v else ""
        else:
            out[k] = redact_text(v, enabled=True)
    return out


def redact_path(path_or_str: str | Path) -> str:
    """Mask host user-home directories in paths exposed to APIs or diagnostics."""
    raw = str(path_or_str)
    out = _WIN_USER_HOME_RE.sub(lambda _m: "<HOME>\\", raw)
    out = _WIN_USER_HOME_SLASH_RE.sub(lambda _m: "<HOME>/", out)
    out = _POSIX_USER_HOME_RE.sub(lambda _m: "<HOME>/", out)
    return out


def safe_display_filename(path_or_str: str | Path) -> str:
    """Return only the sanitized basename (never exposing host filesystem layout)."""
    return Path(str(path_or_str)).name


# ---------------------------------------------------------------------------
# Static ReDoS Guard (real stdlib regex AST audit rejecting catastrophic shapes)
# ---------------------------------------------------------------------------

_REPEAT_OPS = tuple(
    op
    for op in (
        getattr(_sre_parse, "MAX_REPEAT", None),
        getattr(_sre_parse, "MIN_REPEAT", None),
        getattr(_sre_parse, "POSSESSIVE_REPEAT", None),
    )
    if op is not None
)
_ASSERT_OPS = tuple(
    op
    for op in (
        getattr(_sre_parse, "ASSERT", None),
        getattr(_sre_parse, "ASSERT_NOT", None),
    )
    if op is not None
)
_GROUPREF_OPS = tuple(
    op
    for op in (
        getattr(_sre_parse, "GROUPREF", None),
        getattr(_sre_parse, "GROUPREF_EXISTS", None),
    )
    if op is not None
)
_SUBPATTERN_OP = getattr(_sre_parse, "SUBPATTERN")
_BRANCH_OP = getattr(_sre_parse, "BRANCH")
_ATOMIC_GROUP_OP = getattr(_sre_parse, "ATOMIC_GROUP", None)
_MAXREPEAT = _sre_parse.MAXREPEAT
_MAX_CONSECUTIVE_UNBOUNDED_REPEATS = 4


def _is_transparent_unbounded_repeat(op: Any, av: Any) -> bool:
    """Return True if an AST node is an unbounded repeat (optionally wrapped in SUBPATTERN)."""
    if op in _REPEAT_OPS:
        _, max_count, _ = av
        return max_count == _MAXREPEAT
    if op == _SUBPATTERN_OP:
        sub = av[-1]
        if len(sub) == 1:
            inner_op, inner_av = sub[0]
            return _is_transparent_unbounded_repeat(inner_op, inner_av)
    return False


def _audit_regex_ast(
    subpattern: Any,
    *,
    field_name: str,
    pattern: str,
    in_repeat: bool = False,
    in_assert: bool = False,
) -> None:
    consecutive_unbounded = 0
    for op, av in subpattern:
        if _is_transparent_unbounded_repeat(op, av):
            consecutive_unbounded += 1
            if consecutive_unbounded >= _MAX_CONSECUTIVE_UNBOUNDED_REPEATS:
                raise ValueError(
                    f"{field_name} contains {consecutive_unbounded} consecutive unbounded quantifiers "
                    f"(ReDoS risk): {pattern!r}"
                )
        else:
            consecutive_unbounded = 0

        if op in _GROUPREF_OPS:
            raise ValueError(f"{field_name} backreferences are disallowed (ReDoS risk): {pattern!r}")

        if op in _REPEAT_OPS:
            min_count, max_count, inner = av
            is_multi = max_count == _MAXREPEAT or max_count > 1
            if in_repeat and (is_multi or min_count != max_count):
                raise ValueError(
                    f"{field_name} contains nested quantifiers (ReDoS risk): {pattern!r}"
                )
            if in_assert and is_multi:
                raise ValueError(
                    f"{field_name} quantified lookarounds are disallowed (ReDoS risk): {pattern!r}"
                )
            _audit_regex_ast(
                inner,
                field_name=field_name,
                pattern=pattern,
                in_repeat=(in_repeat or is_multi),
                in_assert=in_assert,
            )
            continue

        if op == _BRANCH_OP:
            if in_repeat:
                raise ValueError(
                    f"{field_name} contains quantified alternation (ReDoS risk): {pattern!r}"
                )
            _, branches = av
            for branch in branches:
                _audit_regex_ast(
                    branch,
                    field_name=field_name,
                    pattern=pattern,
                    in_repeat=in_repeat,
                    in_assert=in_assert,
                )
            continue

        if op in _ASSERT_OPS:
            if in_repeat:
                raise ValueError(
                    f"{field_name} quantified lookarounds are disallowed (ReDoS risk): {pattern!r}"
                )
            _, inner = av
            _audit_regex_ast(
                inner,
                field_name=field_name,
                pattern=pattern,
                in_repeat=in_repeat,
                in_assert=True,
            )
            continue

        if op == _SUBPATTERN_OP:
            inner = av[-1]
            _audit_regex_ast(
                inner,
                field_name=field_name,
                pattern=pattern,
                in_repeat=in_repeat,
                in_assert=in_assert,
            )
            continue

        if _ATOMIC_GROUP_OP is not None and op == _ATOMIC_GROUP_OP:
            _audit_regex_ast(
                av,
                field_name=field_name,
                pattern=pattern,
                in_repeat=in_repeat,
                in_assert=in_assert,
            )
            continue


@functools.lru_cache(maxsize=512)
def _audit_and_compile_safe_regex(pattern: str) -> re.Pattern[str]:
    try:
        parsed_ast = _sre_parse.parse(pattern)
    except re.error as exc:
        raise ValueError(f"is not a valid regex: {exc}") from exc
    _audit_regex_ast(parsed_ast, field_name="__FIELD__", pattern=pattern)
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        raise ValueError(f"is not a valid regex: {exc}") from exc


def validate_safe_regex(pattern: str, *, max_len: int = 256, field_name: str = "pattern") -> re.Pattern[str]:
    """Compile a user-supplied regex while rejecting catastrophic ReDoS shapes via AST audit."""
    if len(pattern) > max_len:
        raise ValueError(f"{field_name} exceeds maximum regex length ({max_len} chars)")
    try:
        return _audit_and_compile_safe_regex(pattern)
    except ValueError as exc:
        msg = str(exc)
        if "__FIELD__" in msg:
            raise ValueError(msg.replace("__FIELD__", field_name)) from exc
        raise ValueError(f"{field_name} {msg}") from exc


def resolve_allowed_root(env_var: str = "TOXILLM_ALLOWED_ROOT") -> Path:
    """Resolve the sandbox root directory for MCP file-reading tools."""
    raw = os.environ.get(env_var, "").strip()
    return Path(raw).resolve() if raw else Path.cwd().resolve()


def ensure_within_root(target: str | Path, *, allowed_root: Path | None = None) -> Path:
    """Resolve ``target`` and verify it stays strictly inside ``allowed_root`` (symlink-safe)."""
    root = (allowed_root or resolve_allowed_root()).resolve()
    candidate = Path(target)
    if not candidate.is_absolute():
        candidate = root / candidate
    resolved = candidate.resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise PermissionError("Access denied: requested path is outside the allowed workspace root.") from exc
    return resolved
