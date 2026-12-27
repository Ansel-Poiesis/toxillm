"""Zero-dependency zero-trust read-only JSON-RPC 2.0 stdio MCP Server for ToxiLLM v3.0."""

from __future__ import annotations

import json
import random
import sys
from pathlib import Path
from typing import Any, Optional, TextIO

from toxillm.faults import default_registry
from toxillm.invariants_compiler import compile_invariants_to_scenario
from toxillm.models import FaultRule
from toxillm.redaction import (
    ensure_within_root,
    owasp_for_fault,
    redact_text,
    resolve_allowed_root,
)

SERVER_NAME = "toxillm"
SERVER_VERSION = "3.0.0"
PROTOCOL_VERSION = "2025-06-18"

ALL_FAULT_TYPES: tuple[str, ...] = (
    "unit_scale_lie",
    "schema_nonsense",
    "citation_spoof",
    "tool_poison",
    "tool_arg_drop",
    "stream_sabotage",
    "polarity_flip",
    "reasoning_split",
    "mcp_supply_chain",
    "context_bleed",
)

TOOLS: list[dict[str, Any]] = [
    {
        "name": "chaos_list_faults",
        "description": (
            "List all registered ToxiLLM v3.0 betrayal fault injectors (unit_scale_lie, schema_nonsense, "
            "citation_spoof, tool_poison, tool_arg_drop, stream_sabotage, polarity_flip, reasoning_split, "
            "mcp_supply_chain, context_bleed), their target stages, and OWASP ASI/MCP taxonomy tags."
        ),
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "chaos_compile_invariants",
        "description": (
            "Compile an `invariants.v1.json` manifest inside the allowed workspace root (e.g. from DriftRadar) "
            "into a strictly validated ToxiLLM scenario playbook tailored to the repository's real business rules."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "invariants_path": {
                    "type": "string",
                    "description": "Path to invariants.v1.json within the allowed workspace root.",
                },
                "seed": {"type": "integer", "default": 20261225},
            },
            "required": ["invariants_path"],
        },
    },
    {
        "name": "chaos_inject_preview",
        "description": (
            "Deterministically apply one registered betrayal fault injector to a sample LLM "
            "completion or MCP tool response payload and return redacted before/after excerpts."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "fault_type": {
                    "type": "string",
                    "enum": list(ALL_FAULT_TYPES),
                },
                "sample_text": {"type": "string", "description": "Baseline LLM or MCP text content."},
                "stage": {
                    "type": "string",
                    "enum": ["llm_response", "mcp_response"],
                    "default": "llm_response",
                },
                "seed": {"type": "integer", "default": 42},
            },
            "required": ["fault_type", "sample_text"],
        },
    },
    {
        "name": "chaos_run_demo_audit",
        "description": (
            "Run the built-in zero-key enterprise chaos resilience benchmark comparing a vulnerable "
            "reimbursement client against a guarded fail-closed client."
        ),
        "inputSchema": {"type": "object", "properties": {}},
    },
]


class ChaosLLMMCPServer:
    """Stateless zero-trust JSON-RPC 2.0 MCP handler for ToxiLLM v3.0."""

    def __init__(self, *, allowed_root: Path | str | None = None) -> None:
        self.allowed_root: Path = (
            Path(allowed_root).resolve()
            if allowed_root is not None
            else resolve_allowed_root()
        )

    def handle_payload(self, payload: Any) -> Any:
        """Handle a parsed JSON-RPC 2.0 payload (single request dict or batch array)."""
        if isinstance(payload, dict):
            return self.handle_request(payload)

        if isinstance(payload, list):
            if not payload:
                return {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Invalid Request: empty batch"},
                }
            responses: list[dict[str, Any]] = []
            for item in payload:
                if not isinstance(item, dict):
                    responses.append(
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {
                                "code": -32600,
                                "message": "Invalid Request: batch item must be a JSON object",
                            },
                        }
                    )
                    continue
                res = self.handle_request(item)
                if res is not None:
                    responses.append(res)
            return responses if responses else None

        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "Invalid Request: expected JSON object or batch array"},
        }

    def handle_request(self, req: dict[str, Any]) -> Optional[dict[str, Any]]:
        if not isinstance(req, dict):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request: expected JSON object"},
            }

        method = req.get("method")
        req_id = req.get("id")
        raw_params = req.get("params")
        params = raw_params if isinstance(raw_params, dict) else {}

        if not isinstance(method, str) or not method:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32600, "message": "Invalid Request: missing method"},
            }

        # JSON-RPC 2.0 notifications (absent id or notifications/* with null id) produce no reply
        if req_id is None and ("id" not in req or method.startswith("notifications/")):
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

        if method == "tools/call":
            name = str(params.get("name", ""))
            raw_args = params.get("arguments")
            args = raw_args if isinstance(raw_args, dict) else {}
            try:
                payload = self._dispatch_tool(name, args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
                        "isError": False,
                    },
                }
            except Exception as exc:  # noqa: BLE001
                safe_msg = redact_text(str(exc))
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Error: {safe_msg}"}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def _dispatch_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "chaos_list_faults":
            faults_out: list[dict[str, Any]] = []
            for m in default_registry.list_metadata():
                default_asi, default_mcp, severity = owasp_for_fault(m.fault_type)
                faults_out.append(
                    {
                        "fault_type": m.fault_type,
                        "title": m.title,
                        "category": m.category,
                        "source": default_registry.get_source(m.fault_type),
                        "stages": list(m.supported_stages),
                        "streaming_semantics": m.supports_streaming_semantics,
                        "owasp_asi": list(m.owasp_asi) if m.owasp_asi else default_asi,
                        "owasp_mcp": list(m.owasp_mcp) if m.owasp_mcp else default_mcp,
                        "severity": severity,
                        "description": m.description,
                    }
                )
            return {"count": len(faults_out), "faults": faults_out}

        if name == "chaos_compile_invariants":
            raw_path = args.get("invariants_path")
            if not isinstance(raw_path, str) or not raw_path.strip():
                raise ValueError("Invalid invariants.v1 manifest.")

            # Zero-trust sandbox gate BEFORE any filesystem existence or content check
            try:
                inv_path = ensure_within_root(raw_path, allowed_root=self.allowed_root)
            except (PermissionError, ValueError, OSError):
                raise PermissionError("Access denied — path is outside the allowed workspace root.") from None

            if not inv_path.is_file():
                raise FileNotFoundError("Invariants manifest file not found.")

            try:
                seed = int(args.get("seed", 20261225))
            except (TypeError, ValueError):
                raise ValueError("Invalid seed parameter.") from None

            try:
                scenario = compile_invariants_to_scenario(inv_path, seed=seed)
            except (json.JSONDecodeError, ValueError, TypeError, KeyError, AttributeError, UnicodeDecodeError, OSError):
                raise ValueError("Invalid invariants.v1 manifest.") from None

            return scenario.model_dump(mode="json", exclude_none=True)

        if name == "chaos_inject_preview":
            fault_type = str(args["fault_type"])
            sample_text = str(args["sample_text"])
            stage = str(args.get("stage", "llm_response"))
            rng = random.Random(int(args.get("seed", 42)))
            fault = default_registry.create(fault_type)
            rule = FaultRule(id="preview-rule", fault_type=fault_type, target_stage=stage, probability=1.0)  # type: ignore[arg-type]

            if stage == "mcp_response":
                envelope = {
                    "jsonrpc": "2.0",
                    "id": "preview",
                    "result": {"content": [{"type": "text", "text": sample_text}], "isError": False},
                }
                outcome = fault.apply_mcp_response(envelope, rule, rng)
            else:
                envelope = {
                    "id": "chatcmpl-preview",
                    "object": "chat.completion",
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": sample_text},
                            "finish_reason": "stop",
                        }
                    ],
                }
                outcome = fault.apply_chat_response(envelope, rule, rng)

            owasp_asi, owasp_mcp, severity = owasp_for_fault(fault_type)
            return {
                "fault_type": fault_type,
                "applied": outcome.applied,
                "summary": redact_text(outcome.summary),
                "before_excerpt": redact_text(outcome.before_excerpt),
                "after_excerpt": redact_text(outcome.after_excerpt),
                "owasp_asi": owasp_asi,
                "owasp_mcp": owasp_mcp,
                "severity": severity,
            }

        if name == "chaos_run_demo_audit":
            from toxillm.demos.target_clients import run_enterprise_chaos_demo

            scenario_path = Path(__file__).resolve().parent / "demos" / "enterprise_smoke.yaml"
            report = run_enterprise_chaos_demo(scenario_path=scenario_path)
            return {
                "scenario_name": report.scenario_name,
                "total_injections": report.total_injections,
                "targets": {k: v.model_dump(mode="json") for k, v in report.targets.items()},
            }

        raise ValueError(f"Unknown tool: {name}")


ToxiLLMMCPServer = ChaosLLMMCPServer


def serve_stdio(
    stdin: Optional[TextIO] = None,
    stdout: Optional[TextIO] = None,
    *,
    allowed_root: Path | str | None = None,
) -> None:
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    server = ToxiLLMMCPServer(allowed_root=allowed_root)

    for raw_line in in_stream:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            resp: Any = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error: invalid JSON"},
            }
        else:
            resp = server.handle_payload(req)
        if resp is not None:
            out_stream.write(json.dumps(resp, ensure_ascii=False) + "\n")
            out_stream.flush()
