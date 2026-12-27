"""Base abstraction and shared payload utilities for ToxiLLM v3.0 fault injectors."""

from __future__ import annotations

import copy
import json
import random
import re
from abc import ABC
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel

from toxillm.models import FaultRule, TargetStage
from toxillm.redaction import redact_payload, redact_text

_FENCED_JSON_RE = re.compile(r"```(?:json)?\s*([\s\S]*?)\s*```", re.IGNORECASE)
_JSON_DECODER = json.JSONDecoder()


@dataclass(frozen=True)
class FaultMetadata:
    """Descriptive metadata exposed by each registered fault injector."""

    fault_type: str
    title: str
    category: str
    supported_stages: tuple[TargetStage, ...]
    description: str
    default_params: dict[str, Any] = field(default_factory=dict)
    supports_streaming_semantics: bool = True
    owasp_asi: tuple[str, ...] = ()
    owasp_mcp: tuple[str, ...] = ()
    severity: str = "high"


@dataclass
class FaultOutcome:
    """Result returned by a single fault injector invocation."""

    applied: bool = False
    payload: Any = None
    summary: str = ""
    before_excerpt: str = ""
    after_excerpt: str = ""
    before_full: str = ""
    after_full: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    http_status: int | None = None
    http_headers: dict[str, str] = field(default_factory=dict)
    delay_ms: int = 0
    chunk_delay_ms: int = 0
    stall_after_chunks: int | None = None
    stall_ms: int = 0
    sse_chunks: list[str] | None = None


class BaseFault(ABC):
    """Abstract base class for pluggable ToxiLLM fault injectors."""

    metadata: FaultMetadata
    params_model: type[BaseModel] | None = None

    @classmethod
    def validate_params(cls, params: dict[str, Any]) -> dict[str, Any]:
        """Validate and normalize rule.params using ``params_model`` when defined."""
        if cls.params_model is None:
            return dict(params)
        validated = cls.params_model.model_validate(params)
        return validated.model_dump(exclude_none=True)

    def apply_http_transport(
        self,
        request_body: dict[str, Any],
        rule: FaultRule,
        rng: random.Random,
    ) -> FaultOutcome:
        """Optionally intercept at HTTP transport level before or instead of upstream."""
        return FaultOutcome(applied=False)

    def apply_chat_response(
        self,
        payload: dict[str, Any],
        rule: FaultRule,
        rng: random.Random,
    ) -> FaultOutcome:
        """Mutate a normalized OpenAI Chat Completions JSON payload."""
        return FaultOutcome(applied=False, payload=payload)

    def apply_sse_stream(
        self,
        chunks: list[str],
        rule: FaultRule,
        rng: random.Random,
        *,
        protocol: str = "openai_chat",
    ) -> FaultOutcome:
        """Mutate or truncate a list of SSE event frames (transport-level streaming)."""
        return FaultOutcome(applied=False, sse_chunks=chunks)

    def apply_mcp_request(
        self,
        message: dict[str, Any],
        rule: FaultRule,
        rng: random.Random,
    ) -> FaultOutcome:
        """Mutate an outbound MCP JSON-RPC 2.0 request (e.g., tools/call params)."""
        return FaultOutcome(applied=False, payload=message)

    def apply_mcp_response(
        self,
        message: dict[str, Any],
        rule: FaultRule,
        rng: random.Random,
    ) -> FaultOutcome:
        """Mutate an inbound MCP JSON-RPC 2.0 response (tools/resources/prompts/elicitation/sampling)."""
        return FaultOutcome(applied=False, payload=message)


def clone_payload(payload: Any) -> Any:
    """Deep-copy mutable dicts/lists before mutating so originals remain intact."""
    return copy.deepcopy(payload)


def matches_tool_selector(selector: str | None, candidate: str) -> bool:
    """Match a tool name using exact equality or regex (consistent with ChaosEngine)."""
    if not selector:
        return True
    if selector == candidate:
        return True
    try:
        return bool(re.search(selector, candidate))
    except re.error:
        return False


def make_excerpt(data: Any, max_len: int = 200, *, redact: bool = True) -> str:
    """Render a compact, redacted single-line audit excerpt for logs and HTML reports."""
    if isinstance(data, str):
        text = redact_payload(data, enabled=True) if redact else data
    else:
        source = redact_payload(data, enabled=True) if redact else data
        text = json.dumps(source, ensure_ascii=False, separators=(",", ":"))
    if redact:
        text = redact_text(text, enabled=True)
    text = " ".join(text.split())
    if len(text) <= max_len:
        return text
    return text[: max_len - 1] + "…"


def make_full_snapshot(data: Any, max_len: int = 16_384, *, redact: bool = True) -> str:
    """Render a bounded, redacted full payload snapshot for expandable UI diff inspection."""
    if isinstance(data, str):
        text = redact_payload(data, enabled=True) if redact else data
    else:
        source = redact_payload(data, enabled=True) if redact else data
        text = json.dumps(source, ensure_ascii=False, indent=2)
    if redact:
        text = redact_text(text, enabled=True)
    if len(text) <= max_len:
        return text
    return text[: max_len - 20] + "\n… [truncated]"


def extract_json_object(text: str) -> tuple[dict[str, Any] | None, tuple[int, int] | None]:
    """Extract the first valid JSON object from raw JSON, fenced ```json```, or prose with multiple `{...}`."""
    stripped = text.strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, dict):
                return parsed, None
        except json.JSONDecodeError:
            pass

    for match in _FENCED_JSON_RE.finditer(text):
        candidate = match.group(1).strip()
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed, match.span(1)
        except json.JSONDecodeError:
            continue

    # Use incremental raw_decode so texts containing two separate `{...} ... {...}` blocks parse cleanly
    idx = 0
    length = len(text)
    while idx < length:
        brace = text.find("{", idx)
        if brace == -1:
            break
        try:
            parsed, end_pos = _JSON_DECODER.raw_decode(text, brace)
            if isinstance(parsed, dict):
                return parsed, (brace, end_pos)
        except json.JSONDecodeError:
            pass
        idx = brace + 1

    return None, None


def replace_json_object(
    original_text: str,
    new_obj: dict[str, Any],
    span: tuple[int, int] | None,
) -> str:
    """Re-serialize a mutated JSON object back into the original text layout."""
    serialized = json.dumps(new_obj, ensure_ascii=False)
    if span is None:
        return serialized
    start, end = span
    return original_text[:start] + serialized + original_text[end:]
