"""ToxiLLM — Toxiproxy for LLMs & MCP."""

from __future__ import annotations

from toxillm.cassette import VCRCassette, compute_request_fingerprint
from toxillm.faults import BaseFault, FaultMetadata, FaultOutcome, FaultRegistry, default_registry
from toxillm.mcp_chaos import MCPChaosProxy
from toxillm.models import (
    ChaosScenario,
    FaultRule,
    InjectionEvent,
    ResilienceReport,
    TargetCheckResult,
    TargetSummary,
)
from toxillm.proxy import create_app
from toxillm.reporter import diff_reports
from toxillm.scenario import ChaosEngine, MatchContext, load_scenario, validate_scenario
from toxillm.sdk import GuardrailSuite, ToxiServer, toxi_session
from toxillm.trace_recorder import ChaosTraceRecorder, ToxiTraceRecorder

__version__ = "2.0.0"

__all__ = [
    "__version__",
    "BaseFault",
    "ChaosEngine",
    "ChaosScenario",
    "ChaosTraceRecorder",
    "FaultMetadata",
    "FaultOutcome",
    "FaultRegistry",
    "FaultRule",
    "GuardrailSuite",
    "InjectionEvent",
    "MCPChaosProxy",
    "MatchContext",
    "ResilienceReport",
    "TargetCheckResult",
    "TargetSummary",
    "ToxiServer",
    "ToxiTraceRecorder",
    "VCRCassette",
    "compute_request_fingerprint",
    "create_app",
    "default_registry",
    "diff_reports",
    "load_scenario",
    "toxi_session",
    "validate_scenario",
]
