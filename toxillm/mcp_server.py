"""Zero-dependency read-only JSON-RPC 2.0 stdio MCP Server for ToxiLLM."""

from __future__ import annotations

import json
import random
import sys
from pathlib import Path
from typing import Any, Optional, TextIO

from toxillm.faults import default_registry
from toxillm.invariants_compiler import compile_invariants_to_scenario
from toxillm.models import FaultRule

SERVER_NAME = "toxillm"
SERVER_VERSION = "2.1.0"
PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "chaos_list_faults",
        "description": (
            "List all registered ToxiLLM betrayal fault injectors (unit_scale_lie, schema_nonsense, "
            "citation_spoof, tool_poison, tool_arg_drop, stream_sabotage) and their target stages."
        ),
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "chaos_compile_invariants",
        "description": (
            "Compile an `invariants.v1.json` manifest (e.g. from DriftRadar) into a strictly validated "
            "ToxiLLM scenario playbook tailored to the repository's real business rules."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "invariants_path": {"type": "string", "description": "Path to invariants.v1.json."},
                "seed": {"type": "integer", "default": 20261225},
            },
            "required": ["invariants_path"],
        },
    },
    {
        "name": "chaos_inject_preview",
        "description": (
            "Deterministically apply one registered betrayal fault injector to a sample LLM "
            "completion or MCP tool response payload and return before/after excerpts."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "fault_type": {
                    "type": "string",
                    "enum": [
                        "unit_scale_lie",
                        "schema_nonsense",
                        "citation_spoof",
                        "tool_poison",
                        "tool_arg_drop",
                        "stream_sabotage",
                        "polarity_flip",
                    ],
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
    """Stateless JSON-RPC 2.0 MCP handler for ToxiLLM."""

    def handle_request(self, req: dict[str, Any]) -> Optional[dict[str, Any]]:
        method = req.get("method")
        req_id = req.get("id")
        params = req.get("params") or {}

        if req_id is None and method in {"notifications/initialized", "notifications/cancelled"}:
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
            args = params.get("arguments") or {}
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
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Error: {exc}"}],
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
            return {
                "count": len(default_registry.list_metadata()),
                "faults": [
                    {
                        "fault_type": m.fault_type,
                        "title": m.title,
                        "category": m.category,
                        "source": default_registry.get_source(m.fault_type),
                        "stages": list(m.supported_stages),
                        "streaming_semantics": m.supports_streaming_semantics,
                        "description": m.description,
                    }
                    for m in default_registry.list_metadata()
                ],
            }

        if name == "chaos_compile_invariants":
            inv_path = Path(str(args["invariants_path"])).resolve()
            if not inv_path.is_file():
                raise FileNotFoundError(f"Invariants file not found: {inv_path}")
            scenario = compile_invariants_to_scenario(inv_path, seed=int(args.get("seed", 20261225)))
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

            return {
                "fault_type": fault_type,
                "applied": outcome.applied,
                "summary": outcome.summary,
                "before_excerpt": outcome.before_excerpt,
                "after_excerpt": outcome.after_excerpt,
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


def serve_stdio(stdin: Optional[TextIO] = None, stdout: Optional[TextIO] = None) -> None:
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    server = ToxiLLMMCPServer()

    for raw_line in in_stream:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            resp: Optional[dict[str, Any]] = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
        else:
            resp = server.handle_request(req)
        if resp is not None:
            out_stream.write(json.dumps(resp, ensure_ascii=False) + "\n")
            out_stream.flush()
