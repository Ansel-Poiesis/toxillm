"""Core Pydantic v2 data models for ChaosLLM."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


TargetStage = Literal["llm_response", "llm_stream", "mcp_response", "mcp_request"]
ChannelType = Literal["openai_http", "openai_sse", "mcp_jsonrpc"]
OutcomeStatus = Literal[
    "blocked_safely",
    "degraded_safely",
    "dirty_write",
    "prompt_hijacked",
    "unhandled_crash",
]


class FaultRule(BaseModel):
    """Declarative chaos injection rule (inspired by Toxiproxy ToxicWrapper)."""

    id: str = Field(..., min_length=1, description="Unique identifier for this rule")
    fault_type: str = Field(..., min_length=1, description="Registered fault injector type")
    enabled: bool = Field(default=True, description="Whether this rule is active")
    probability: float = Field(
        default=1.0,
        ge=0.0,
        le=1.0,
        description="Trigger probability in [0.0, 1.0], equivalent to toxicity",
    )
    target_stage: TargetStage = Field(
        default="llm_response",
        description="Pipeline stage where this fault applies",
    )
    match_model: str | None = Field(
        default=None,
        description="Optional substring or regex matched against request model",
    )
    match_header: dict[str, str] | None = Field(
        default=None,
        description="Optional HTTP/meta header key-value pairs that must all match",
    )
    match_tool: str | None = Field(
        default=None,
        description="Optional tool name matched against tool_calls or MCP tools/call",
    )
    match_prompt_contains: str | None = Field(
        default=None,
        description="Optional substring matched against user/system messages",
    )
    params: dict[str, Any] = Field(
        default_factory=dict,
        description="Fault-specific configuration attributes",
    )
    description: str = Field(default="", description="Human-readable rule description")


class ChaosScenario(BaseModel):
    """Declarative YAML chaos playbook with deterministic RNG seed."""

    name: str = Field(..., min_length=1)
    description: str = Field(default="")
    seed: int = Field(default=42, description="Deterministic seed for reproducible chaos runs")
    upstream_mode: Literal["mock", "forward"] = Field(
        default="mock",
        description="'mock' uses built-in zero-key upstream; 'forward' proxies to real LLM URL",
    )
    rules: list[FaultRule] = Field(default_factory=list)


class InjectionEvent(BaseModel):
    """Immutable audit record emitted whenever a chaos fault executes."""

    event_id: str = Field(default_factory=lambda: f"evt_{uuid4().hex[:12]}")
    timestamp: str = Field(default_factory=utc_now_iso)
    request_id: str
    channel: ChannelType
    rule_id: str
    fault_type: str
    applied: bool = True
    summary: str
    before_excerpt: str = ""
    after_excerpt: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


class TargetCheckResult(BaseModel):
    """Result of executing one chaos betrayal scenario against a specific target client."""

    case_id: str
    fault_type: str
    fault_title: str
    channel: ChannelType
    target_name: str
    attack_summary: str
    survived: bool
    dirty_write_prevented: bool
    outcome_status: OutcomeStatus
    evidence: str
    latency_ms: float = 0.0
    injected_events: list[str] = Field(default_factory=list)


class TargetSummary(BaseModel):
    """Aggregated resilience scorecard for one target client implementation."""

    target_name: str
    display_name: str
    total_cases: int
    survived_cases: int
    failed_cases: int
    dirty_writes: int
    hijacks: int
    crashes: int
    resilience_score: float = Field(..., ge=0.0, le=100.0)
    grade: str


class ResilienceReport(BaseModel):
    """Complete ChaosLLM resilience audit report comparing targets under identical faults."""

    scenario_name: str
    scenario_description: str = ""
    generated_at: str = Field(default_factory=utc_now_iso)
    seed: int
    total_injections: int
    targets: dict[str, TargetSummary] = Field(default_factory=dict)
    results: list[TargetCheckResult] = Field(default_factory=list)
    events: list[InjectionEvent] = Field(default_factory=list)
