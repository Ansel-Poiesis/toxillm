"""Base abstraction and shared payload utilities for ChaosLLM fault injectors."""

from __future__ import annotations

import copy
import json
import random
import re
from abc import ABC
from dataclasses import dataclass, field
from typing import Any

from chaos_llm.models import FaultRule, TargetStage

_FENCED_JSON_RE = re.compile(r"```(?:json)?\s*([\s\S]*?)\s*```", re.IGNORECASE)


@dataclass(frozen=True)
class FaultMetadata:
    """Descriptive metadata exposed by each registered fault injector."""

    fault_type: str
    title: str
    category: str
    supported_stages: tuple[TargetStage, ...]
    description: str
    default_params: dict[str, Any] = field(default_factory=dict)


@dataclass
class FaultOutcome:
    """Result returned by a single fault injector invocation."""

    applied: bool = False
    payload: Any = None
    summary: str = ""
    before_excerpt: str = ""
    after_excerpt: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    http_status: int | None = None
    http_headers: dict[str, str] = field(default_factory=dict)
    delay_ms: int = 0
    sse_chunks: list[str] | None = None


class BaseFault(ABC):
    """Abstract base class for pluggable ChaosLLM fault injectors."""

    metadata: FaultMetadata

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
        """Mutate an OpenAI-compatible non-streaming chat completion JSON payload."""
        return FaultOutcome(applied=False, payload=payload)

    def apply_sse_stream(
        self,
        chunks: list[str],
        rule: FaultRule,
        rng: random.Random,
    ) -> FaultOutcome:
        """Mutate or truncate a list of OpenAI-compatible SSE event frames."""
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
        """Mutate an inbound MCP JSON-RPC 2.0 response (e.g., tools/call or tools/list result)."""
        return FaultOutcome(applied=False, payload=message)


def clone_payload(payload: Any) -> Any:
    """Deep-copy mutable dicts/lists before mutating so originals remain intact."""
    return copy.deepcopy(payload)


def make_excerpt(data: Any, max_len: int = 200) -> str:
    """Render a compact, single-line audit excerpt for logs and HTML reports."""
    if isinstance(data, str):
        text = data
    else:
        text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    text = " ".join(text.split())
    if len(text) <= max_len:
        return text
    return text[: max_len - 1] + "…"


def extract_json_object(text: str) -> tuple[dict[str, Any] | None, tuple[int, int] | None]:
    """Extract a JSON object either from raw JSON text or a ```json fenced block.

    Returns ``(parsed_dict, span_in_text)`` where ``span_in_text`` is ``None`` when the
    whole string is pure JSON.
    """
    stripped = text.strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, dict):
                return parsed, None
        except json.JSONDecodeError:
            pass

    match = _FENCED_JSON_RE.search(text)
    if match:
        candidate = match.group(1).strip()
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed, match.span(1)
        except json.JSONDecodeError:
            pass

    # Fallback: find the first balanced JSON object inside prose
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        candidate = text[start : end + 1]
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed, (start, end + 1)
        except json.JSONDecodeError:
            pass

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
