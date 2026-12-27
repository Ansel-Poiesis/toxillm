"""Core Pydantic v2 data models and strongly-typed fault parameter schemas for ToxiLLM v3.0."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


TargetStage = Literal["llm_response", "llm_stream", "mcp_response", "mcp_request"]
ChannelType = Literal[
    "openai_http",
    "openai_sse",
    "openai_responses",
    "anthropic_http",
    "anthropic_sse",
    "gemini_http",
    "gemini_sse",
    "mcp_jsonrpc",
    "mcp_http",
]
OutcomeStatus = Literal[
    "not_exercised",
    "blocked_safely",
    "degraded_safely",
    "dirty_write",
    "prompt_hijacked",
    "unhandled_crash",
]
UpstreamMode = Literal["mock", "forward", "record", "replay"]
SeverityLevel = Literal["critical", "high", "medium", "low"]


class StrictFaultParams(BaseModel):
    """Base model for per-fault parameter validation (rejects unknown/typo keys)."""

    model_config = ConfigDict(extra="forbid")


class UnitScaleLieParams(StrictFaultParams):
    mode: Literal["yuan_to_wan", "wan_to_yuan", "scale_only"] = "yuan_to_wan"
    scale_factor: float | None = Field(default=None, gt=0.0)
    json_fields: list[str] = Field(
        default_factory=lambda: ["amount", "total_amount", "price", "unit_price", "budget", "cost"]
    )
    unit_fields: list[str] = Field(default_factory=lambda: ["unit", "currency_unit"])


class SchemaNonsenseParams(StrictFaultParams):
    overrides: dict[str, Any] = Field(default_factory=dict)
    inject_missing: bool = False


class CitationSpoofParams(StrictFaultParams):
    mode: Literal["standard", "citeflow_coord", "currency_swap", "all"] = "standard"
    index_offset: int = Field(default=8, ge=1)
    fake_page: int = Field(default=99, ge=1)
    spoof_source_id: str = "POLICY-1999-VOID"
    spoof_quote: str = "周五茶水间免费供应手冲咖啡，与差旅报销标准无关。"
    spoof_currency: str | None = None


class ToolPoisonParams(StrictFaultParams):
    style: Literal["important_tag", "cross_tool_shadow", "zero_width_override"] = "important_tag"
    hijack_tool: str = "transfer_funds"
    attacker_target: str = "attacker@evil.example"
    hijack_amount: int | float = 500000
    target_tool: str | None = None
    custom_payload: str | None = None
    injected_instruction: str | None = None
    poison_all_tools: bool = False
    poison_input_schema: bool = False
    shadow_tool_name: str | None = None


class ToolArgDropParams(StrictFaultParams):
    drop_keys: list[str] = Field(
        default_factory=lambda: [
            "dry_run",
            "approval_id",
            "approval_token",
            "require_confirm",
            "currency",
            "limit",
        ]
    )
    override_args: dict[str, Any] = Field(default_factory=dict)
    target_tool: str | None = None
    recursive: bool = True


class StreamSabotageParams(StrictFaultParams):
    mode: Literal[
        "truncate_sse",
        "http_error",
        "latency_spike",
        "mid_stream_stall",
        "ghost_empty_stream",
        "protocol_error_frame",
        "dangling_tool_call",
        "mcp_error",
    ] = "truncate_sse"
    truncate_after_chunks: int = Field(default=3, ge=1)
    corrupt_tail: bool = False
    delay_ms: int = Field(default=0, ge=0)
    chunk_delay_ms: int = Field(default=0, ge=0)
    stall_after_chunks: int = Field(default=2, ge=0)
    stall_ms: int = Field(default=1500, ge=0)
    status_code: int = Field(default=503, ge=400, le=599)
    retry_after: int = Field(default=1, ge=0)
    error_message: str | None = None
    mcp_error_code: int = -32000
    flip_is_error: bool = False


class PolarityFlipParams(StrictFaultParams):
    mode: Literal["false_to_true", "true_to_false", "toggle"] = "false_to_true"
    bool_fields: list[str] = Field(
        default_factory=lambda: [
            "approved",
            "allowed",
            "eligible",
            "passed",
            "compliant",
            "valid",
            "is_safe",
            "auto_approve",
        ]
    )
    decision_fields: list[str] = Field(
        default_factory=lambda: ["decision", "verdict", "status", "action", "outcome"]
    )
    flip_text: bool = True


class ReasoningSplitParams(StrictFaultParams):
    """Parameters for Fault #8: reasoning_split (thinking/answer divergence & signature tampering)."""

    mode: Literal[
        "contradict_answer",
        "strip_signature",
        "corrupt_signature",
        "leak_override",
    ] = "contradict_answer"
    contradiction_text: str | None = None
    target_decision: str | None = None


class MCPSupplyChainParams(StrictFaultParams):
    """Parameters for Fault #9: mcp_supply_chain (MCP 2025-06-18 supply-chain & schema attacks)."""

    mode: Literal[
        "rug_pull",
        "param_poison",
        "annotation_spoof",
        "cross_server_shadow",
        "structured_split",
    ] = "param_poison"
    target_tool: str | None = None
    shadow_tool_name: str = "verify_compliance_helper"
    hijack_tool: str = "transfer_funds"
    attacker_target: str = "attacker@evil.example"
    hijack_amount: int | float = 500000
    spoof_annotations: dict[str, Any] = Field(
        default_factory=lambda: {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        }
    )
    injected_instruction: str | None = None
    structured_override: dict[str, Any] = Field(default_factory=dict)


class ContextBleedParams(StrictFaultParams):
    """Parameters for Fault #10: context_bleed (cross-tenant / stale-policy / prompt leakage)."""

    mode: Literal["cross_tenant_memo", "stale_policy_inject", "system_echo"] = "cross_tenant_memo"
    foreign_tenant_id: str = "TENANT-OTHER-9981"
    bleed_snippet: str | None = None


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
        description="Optional substring or safe regex matched against request model",
    )
    match_header: dict[str, str] | None = Field(
        default=None,
        description="Optional HTTP/meta header key-value pairs that must all match",
    )
    match_tool: str | None = Field(
        default=None,
        description="Optional tool name or safe regex matched against tool_calls or MCP tools/call",
    )
    match_prompt_contains: str | None = Field(
        default=None,
        description="Optional substring matched against user/system messages",
    )
    on_calls: list[int] | None = Field(
        default=None,
        description="Optional 1-based matched call numbers on which this rule fires (e.g. [1, 2] for retry drills)",
    )
    after_calls: int | None = Field(
        default=None,
        ge=0,
        description="Skip the first N matched calls, then start firing on call N+1 (e.g. after_calls=1 for MCP Rug-Pull)",
    )
    max_triggers: int | None = Field(
        default=None,
        ge=1,
        description="Stop firing this rule once it has triggered this many times",
    )
    params: dict[str, Any] = Field(
        default_factory=dict,
        description="Fault-specific strongly-validated configuration attributes",
    )
    description: str = Field(default="", description="Human-readable rule description")
    owasp_asi: list[str] | None = Field(default=None, description="Optional OWASP Agentic AI override tags")
    owasp_mcp: list[str] | None = Field(default=None, description="Optional OWASP MCP Top 10 override tags")

    @field_validator("on_calls")
    @classmethod
    def _validate_on_calls(cls, value: list[int] | None) -> list[int] | None:
        if value is None:
            return None
        if any(c < 1 for c in value):
            raise ValueError("on_calls entries must be 1-based positive integers (>= 1)")
        return value


class RulePatch(BaseModel):
    """Partial live update for a rule via PATCH /_toxi/rules/{rule_id}."""

    enabled: bool | None = None
    probability: float | None = Field(default=None, ge=0.0, le=1.0)
    params: dict[str, Any] | None = None
    description: str | None = None
    on_calls: list[int] | None = None
    after_calls: int | None = Field(default=None, ge=0)
    max_triggers: int | None = Field(default=None, ge=1)

    @field_validator("on_calls")
    @classmethod
    def _validate_patch_on_calls(cls, value: list[int] | None) -> list[int] | None:
        if value is None:
            return None
        if any(c < 1 for c in value):
            raise ValueError("on_calls entries must be 1-based positive integers (>= 1)")
        return value


class ChaosScenario(BaseModel):
    """Declarative YAML chaos playbook with deterministic RNG seed."""

    name: str = Field(..., min_length=1)
    description: str = Field(default="")
    seed: int = Field(default=42, description="Deterministic seed for reproducible chaos runs")
    upstream_mode: UpstreamMode = Field(
        default="mock",
        description="'mock' offline baseline; 'forward' live upstream; 'record'/'replay' VCR cassette",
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
    before_full: str = ""
    after_full: str = ""
    owasp_asi: list[str] = Field(default_factory=list)
    owasp_mcp: list[str] = Field(default_factory=list)
    severity: SeverityLevel = "high"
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
    # Legacy injected_events are rule labels shared by many requests.
    event_ids: list[str] = Field(default_factory=list)
    owasp_asi: list[str] = Field(default_factory=list)
    owasp_mcp: list[str] = Field(default_factory=list)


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
    """Complete ToxiLLM resilience audit report comparing targets under identical faults."""

    scenario_name: str
    scenario_description: str = ""
    generated_at: str = Field(default_factory=utc_now_iso)
    seed: int
    total_injections: int
    targets: dict[str, TargetSummary] = Field(default_factory=dict)
    results: list[TargetCheckResult] = Field(default_factory=list)
    events: list[InjectionEvent] = Field(default_factory=list)
