"""ToxiLLM — Toxiproxy for LLMs & MCP (with PEP 562 lazy exports for fast CLI startup)."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

__version__ = "3.0.0"

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "VCRCassette": ("toxillm.cassette", "VCRCassette"),
    "compute_request_fingerprint": ("toxillm.cassette", "compute_request_fingerprint"),
    "BaseFault": ("toxillm.faults", "BaseFault"),
    "FaultMetadata": ("toxillm.faults", "FaultMetadata"),
    "FaultOutcome": ("toxillm.faults", "FaultOutcome"),
    "FaultRegistry": ("toxillm.faults", "FaultRegistry"),
    "default_registry": ("toxillm.faults", "default_registry"),
    "MCPChaosProxy": ("toxillm.mcp_chaos", "MCPChaosProxy"),
    "ChaosScenario": ("toxillm.models", "ChaosScenario"),
    "FaultRule": ("toxillm.models", "FaultRule"),
    "InjectionEvent": ("toxillm.models", "InjectionEvent"),
    "ResilienceReport": ("toxillm.models", "ResilienceReport"),
    "TargetCheckResult": ("toxillm.models", "TargetCheckResult"),
    "TargetSummary": ("toxillm.models", "TargetSummary"),
    "create_app": ("toxillm.proxy", "create_app"),
    "owasp_for_fault": ("toxillm.redaction", "owasp_for_fault"),
    "redact_payload": ("toxillm.redaction", "redact_payload"),
    "redact_text": ("toxillm.redaction", "redact_text"),
    "diff_reports": ("toxillm.reporter", "diff_reports"),
    "ratchet_check": ("toxillm.reporter", "ratchet_check"),
    "save_diff_html_report": ("toxillm.reporter", "save_diff_html_report"),
    "save_sarif_report": ("toxillm.reporter", "save_sarif_report"),
    "ChaosEngine": ("toxillm.scenario", "ChaosEngine"),
    "MatchContext": ("toxillm.scenario", "MatchContext"),
    "load_scenario": ("toxillm.scenario", "load_scenario"),
    "validate_scenario": ("toxillm.scenario", "validate_scenario"),
    "GuardrailSuite": ("toxillm.sdk", "GuardrailSuite"),
    "ToxiServer": ("toxillm.sdk", "ToxiServer"),
    "toxi_session": ("toxillm.sdk", "toxi_session"),
    "ChaosTraceRecorder": ("toxillm.trace_recorder", "ChaosTraceRecorder"),
    "ToxiTraceRecorder": ("toxillm.trace_recorder", "ToxiTraceRecorder"),
}

__all__ = ["__version__", *sorted(_LAZY_EXPORTS.keys())]

if TYPE_CHECKING:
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
    from toxillm.redaction import owasp_for_fault, redact_payload, redact_text
    from toxillm.reporter import diff_reports, ratchet_check, save_diff_html_report, save_sarif_report
    from toxillm.scenario import ChaosEngine, MatchContext, load_scenario, validate_scenario
    from toxillm.sdk import GuardrailSuite, ToxiServer, toxi_session
    from toxillm.trace_recorder import ChaosTraceRecorder, ToxiTraceRecorder


def __getattr__(name: str) -> Any:
    spec = _LAZY_EXPORTS.get(name)
    if spec is None:
        raise AttributeError(f"module 'toxillm' has no attribute {name!r}")
    mod_name, attr_name = spec
    module = importlib.import_module(mod_name)
    value = getattr(module, attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals().keys()) | set(__all__))
