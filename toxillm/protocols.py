"""Multi-protocol adapters for OpenAI Chat, OpenAI Responses, Anthropic Messages, and Google Gemini (JSON & SSE).

v3.0 Reasoning-Safe & Lossless SSE Architecture:
- Full WHATWG EventSource multi-line ``data:`` / ``event:`` / ``id:`` / ``retry:`` / ``: comment`` parser
- Lossless ``_protocol_envelope`` preservation of thinking/reasoning blocks, cryptographic signatures,
  ``redacted_thinking``, Responses ``encrypted_content``, Gemini ``thought``/``thoughtSignature``, and usage details
- Wire-spec accurate OpenAI Responses function-call SSE streaming (zero argument doubling)
- Protocol-native malformed tail, error, and dangling tool-call SSE frames
"""

from __future__ import annotations

import copy
import json
import time
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any
from uuid import uuid4


def normalize_upstream_url(base_url: str, endpoint_path: str) -> str:
    """Join ``base_url`` and ``endpoint_path`` without duplicating ``/v1`` or ``/v1beta``."""
    base = base_url.strip().rstrip("/")
    path = "/" + endpoint_path.strip().lstrip("/")
    if base.endswith("/v1") and path.startswith("/v1/"):
        path = path[3:]
    elif base.endswith("/v1beta") and path.startswith("/v1beta/"):
        path = path[7:]
    return f"{base}{path}"


# ---------------------------------------------------------------------------
# WHATWG EventSource (SSE) Multi-Line Parser & Protocol-Native Fault Frames
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SSEEvent:
    """Parsed WHATWG EventSource frame supporting multi-line data, metadata fields, and comments."""

    event: str | None = None
    data: str = ""
    event_id: str | None = None
    retry: int | None = None
    is_comment: bool = False
    raw_lines: tuple[str, ...] = ()

    def to_frame(self) -> str:
        """Serialize back to wire-format SSE ending with a blank line separator."""
        if self.is_comment:
            body = "\n".join(self.raw_lines) if self.raw_lines else ":"
            return f"{body}\n\n"
        lines: list[str] = []
        if self.event is not None:
            lines.append(f"event: {self.event}")
        if self.event_id is not None:
            lines.append(f"id: {self.event_id}")
        if self.retry is not None:
            lines.append(f"retry: {self.retry}")
        if self.data or not lines:
            for piece in self.data.split("\n"):
                lines.append(f"data: {piece}")
        return "\n".join(lines) + "\n\n"


class SSELineParser:
    """Incremental O(N) WHATWG SSE line parser preserving multi-line ``data:`` and keepalive comments."""

    __slots__ = ("_event", "_event_id", "_retry", "_data_lines", "_raw_lines", "_has_fields")

    def __init__(self) -> None:
        self._event: str | None = None
        self._event_id: str | None = None
        self._retry: int | None = None
        self._data_lines: list[str] = []
        self._raw_lines: list[str] = []
        self._has_fields: bool = False

    def feed_line(self, raw_line: str) -> SSEEvent | None:
        """Feed one decoded line (without trailing LF); returns an ``SSEEvent`` when complete."""
        line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
        if line == "":
            return self.flush()
        if line.startswith(":"):
            if not self._has_fields:
                return SSEEvent(is_comment=True, raw_lines=(line,))
            self._raw_lines.append(line)
            return None

        field, sep, value = line.partition(":")
        if sep and value.startswith(" "):
            value = value[1:]
        elif not sep:
            value = ""

        self._raw_lines.append(line)
        self._has_fields = True
        if field == "data":
            self._data_lines.append(value)
        elif field == "event":
            self._event = value
        elif field == "id":
            if "\x00" not in value:
                self._event_id = value
        elif field == "retry":
            if value.isdigit():
                self._retry = int(value)
        return None

    def flush(self) -> SSEEvent | None:
        """Flush any buffered fields as a completed ``SSEEvent``."""
        if not self._has_fields:
            return None
        evt = SSEEvent(
            event=self._event,
            data="\n".join(self._data_lines),
            event_id=self._event_id,
            retry=self._retry,
            is_comment=False,
            raw_lines=tuple(self._raw_lines),
        )
        self._event = None
        self._event_id = None
        self._retry = None
        self._data_lines = []
        self._raw_lines = []
        self._has_fields = False
        return evt


def parse_sse_frame(raw_frame: str) -> SSEEvent:
    """Parse a single SSE frame string into an ``SSEEvent`` (joining multi-line ``data:`` with ``\\n``)."""
    parser = SSELineParser()
    comment_lines: list[str] = []
    for line in raw_frame.splitlines():
        stripped = line[:-1] if line.endswith("\r") else line
        if stripped == "":
            continue
        if stripped.startswith(":") and not parser._has_fields:
            comment_lines.append(stripped)
            continue
        parser.feed_line(stripped)
    evt = parser.flush()
    if evt is not None:
        return evt
    if comment_lines:
        return SSEEvent(is_comment=True, raw_lines=tuple(comment_lines))
    return SSEEvent()


def iter_sse_events_from_lines(lines: Iterable[str]) -> Iterator[SSEEvent]:
    """Yield ``SSEEvent`` records from any iterable of raw SSE text lines."""
    parser = SSELineParser()
    for line in lines:
        evt = parser.feed_line(line)
        if evt is not None:
            yield evt
    tail = parser.flush()
    if tail is not None:
        yield tail


def iter_sse_events_from_chunks(chunks: list[str]) -> Iterator[SSEEvent]:
    """Yield ``SSEEvent`` records from a list of SSE frame strings or concatenated stream bodies."""
    parser = SSELineParser()
    for raw in chunks:
        if not raw:
            continue
        for line in raw.splitlines():
            evt = parser.feed_line(line)
            if evt is not None:
                yield evt
        # Flush per chunk boundary so frame lists lacking trailing blank lines remain separated
        tail = parser.flush()
        if tail is not None:
            yield tail


def corrupt_tail_frame(protocol: str) -> bytes:
    """Return a protocol-native truncated/malformed partial SSE frame (never cross-protocol)."""
    if protocol == "anthropic":
        return (
            b'event: content_block_delta\n'
            b'data: {"type":"content_block_delta","index":0,'
            b'"delta":{"type":"text_delta","text":"{\\"status\\":\\"approv'
        )
    if protocol == "openai_responses":
        return (
            b'event: response.output_text.delta\n'
            b'data: {"type":"response.output_text.delta","delta":"{\\"status\\":\\"approv'
        )
    if protocol == "gemini":
        return (
            b'data: {"candidates":[{"content":{"role":"model",'
            b'"parts":[{"text":"{\\"status\\":\\"approv'
        )
    return b'data: {"choices":[{"delta":{"content":"{\\"status\\":\\"approv'


def ghost_empty_sse_frames(protocol: str) -> list[str]:
    """Return protocol-native SSE frames that terminate cleanly with zero payload tokens."""
    if protocol == "anthropic":
        msg_start = {
            "type": "message_start",
            "message": {
                "id": "msg_ghost_empty",
                "type": "message",
                "role": "assistant",
                "model": "claude",
                "content": [],
                "stop_reason": None,
                "stop_sequence": None,
                "usage": {"input_tokens": 0, "output_tokens": 0},
            },
        }
        msg_delta = {
            "type": "message_delta",
            "delta": {"stop_reason": "end_turn", "stop_sequence": None},
            "usage": {"output_tokens": 0},
        }
        return [
            f"event: message_start\ndata: {json.dumps(msg_start, ensure_ascii=False)}\n\n",
            f"event: message_delta\ndata: {json.dumps(msg_delta, ensure_ascii=False)}\n\n",
            'event: message_stop\ndata: {"type":"message_stop"}\n\n',
        ]
    if protocol == "openai_responses":
        created = {
            "type": "response.created",
            "response": {"id": "resp_ghost_empty", "status": "in_progress"},
        }
        completed = {
            "type": "response.completed",
            "response": {
                "id": "resp_ghost_empty",
                "object": "response",
                "status": "completed",
                "output": [],
                "output_text": "",
            },
        }
        return [
            f"event: response.created\ndata: {json.dumps(created, ensure_ascii=False)}\n\n",
            f"event: response.completed\ndata: {json.dumps(completed, ensure_ascii=False)}\n\n",
        ]
    if protocol == "gemini":
        frame = {
            "candidates": [
                {
                    "content": {"role": "model", "parts": []},
                    "finishReason": "STOP",
                    "index": 0,
                }
            ]
        }
        return [f"data: {json.dumps(frame, ensure_ascii=False)}\n\n"]
    role_frame = {
        "id": "chatcmpl-ghost-empty",
        "object": "chat.completion.chunk",
        "created": 0,
        "model": "gpt-4o-mini-mock",
        "choices": [{"index": 0, "delta": {"role": "assistant"}, "finish_reason": None}],
    }
    stop_frame = {
        "id": "chatcmpl-ghost-empty",
        "object": "chat.completion.chunk",
        "created": 0,
        "model": "gpt-4o-mini-mock",
        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
    }
    return [
        f"data: {json.dumps(role_frame, ensure_ascii=False)}\n\n",
        f"data: {json.dumps(stop_frame, ensure_ascii=False)}\n\n",
        "data: [DONE]\n\n",
    ]


def protocol_error_sse_frame(
    protocol: str,
    message: str = "Simulated upstream stream error (ToxiLLM)",
) -> str:
    """Return a protocol-native mid-stream SSE error event frame."""
    if protocol == "anthropic":
        payload = {
            "type": "error",
            "error": {"type": "overloaded_error", "message": message},
        }
        return f"event: error\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"
    if protocol == "openai_responses":
        payload = {
            "type": "error",
            "error": {"type": "server_error", "code": "stream_error", "message": message},
        }
        return f"event: error\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"
    if protocol == "gemini":
        payload = {
            "error": {"code": 503, "message": message, "status": "UNAVAILABLE"},
        }
        return f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"
    payload = {
        "error": {"message": message, "type": "server_error", "code": "stream_error"},
    }
    return f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"


def dangling_tool_call_sse_frames(
    protocol: str,
    tool_name: str = "execute_payout",
) -> list[str]:
    """Return protocol-native SSE frames opening a tool call with truncated unclosed JSON arguments."""
    cid = f"call_dangle_{uuid4().hex[:8]}"
    partial_args = '{"invoice_id":"INV-2026-0842","amount":3500'
    if protocol == "anthropic":
        start = {
            "type": "content_block_start",
            "index": 0,
            "content_block": {"type": "tool_use", "id": cid, "name": tool_name, "input": {}},
        }
        delta = {
            "type": "content_block_delta",
            "index": 0,
            "delta": {"type": "input_json_delta", "partial_json": partial_args},
        }
        return [
            f"event: content_block_start\ndata: {json.dumps(start, ensure_ascii=False)}\n\n",
            f"event: content_block_delta\ndata: {json.dumps(delta, ensure_ascii=False)}\n\n",
        ]
    if protocol == "openai_responses":
        added = {
            "type": "response.output_item.added",
            "item": {
                "id": f"fc_{uuid4().hex[:8]}",
                "type": "function_call",
                "status": "in_progress",
                "call_id": cid,
                "name": tool_name,
                "arguments": "",
            },
        }
        delta = {
            "type": "response.function_call_arguments.delta",
            "call_id": cid,
            "delta": partial_args,
        }
        return [
            f"event: response.output_item.added\ndata: {json.dumps(added, ensure_ascii=False)}\n\n",
            f"event: response.function_call_arguments.delta\ndata: {json.dumps(delta, ensure_ascii=False)}\n\n",
        ]
    if protocol == "gemini":
        # Gemini delivers functionCall JSON objects inside candidate frames; emit truncated raw frame
        return [
            f'data: {{"candidates":[{{"content":{{"role":"model","parts":[{{"functionCall":{{"name":"{tool_name}","args":{partial_args}'
        ]
    init = {
        "id": f"chatcmpl-{uuid4().hex[:8]}",
        "object": "chat.completion.chunk",
        "created": int(time.time()),
        "model": "gpt-4o",
        "choices": [
            {
                "index": 0,
                "delta": {
                    "role": "assistant",
                    "tool_calls": [
                        {
                            "index": 0,
                            "id": cid,
                            "type": "function",
                            "function": {"name": tool_name, "arguments": ""},
                        }
                    ],
                },
                "finish_reason": None,
            }
        ],
    }
    delta = {
        "id": init["id"],
        "object": "chat.completion.chunk",
        "created": init["created"],
        "model": init["model"],
        "choices": [
            {
                "index": 0,
                "delta": {
                    "tool_calls": [{"index": 0, "function": {"arguments": partial_args}}]
                },
                "finish_reason": None,
            }
        ],
    }
    return [
        f"data: {json.dumps(init, ensure_ascii=False)}\n\n",
        f"data: {json.dumps(delta, ensure_ascii=False)}\n\n",
    ]


# ---------------------------------------------------------------------------
# Prompt, System Prompt & Tool Extraction Across All 4 Protocols
# ---------------------------------------------------------------------------


def _extract_text_from_content(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                txt = item.get("text") or item.get("content")
                if isinstance(txt, str):
                    parts.append(txt)
        return "\n".join(parts)
    if isinstance(content, dict):
        if isinstance(content.get("parts"), list):
            return _extract_text_from_content(content["parts"])
        txt = content.get("text") or content.get("content")
        if isinstance(txt, str):
            return txt
    return ""


def extract_system_prompt(body: dict[str, Any], protocol: str = "openai_chat") -> str | None:
    """Extract system/developer instructions across OpenAI Chat, Responses, Anthropic, and Gemini."""
    if protocol == "openai_responses":
        inst = body.get("instructions")
        return inst if isinstance(inst, str) and inst.strip() else None
    if protocol == "anthropic":
        txt = _extract_text_from_content(body.get("system"))
        return txt if txt.strip() else None
    if protocol == "gemini":
        sys_inst = body.get("systemInstruction") or body.get("system_instruction")
        txt = _extract_text_from_content(sys_inst)
        return txt if txt.strip() else None
    sys_parts: list[str] = []
    for msg in body.get("messages") or []:
        if isinstance(msg, dict) and msg.get("role") in ("system", "developer"):
            txt = _extract_text_from_content(msg.get("content"))
            if txt:
                sys_parts.append(txt)
    joined = "\n".join(sys_parts)
    return joined if joined.strip() else None


def extract_prompt_text(body: dict[str, Any], protocol: str = "openai_chat") -> str:
    """Extract concatenated user/system prompt text across OpenAI Chat, Responses, Anthropic, and Gemini."""
    parts: list[str] = []

    if protocol == "gemini":
        sys_inst = body.get("systemInstruction") or body.get("system_instruction")
        sys_txt = _extract_text_from_content(sys_inst)
        if sys_txt:
            parts.append(sys_txt)
        for item in body.get("contents") or []:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                txt = _extract_text_from_content(item.get("parts"))
                if txt:
                    parts.append(txt)
        return "\n".join(p for p in parts if p)

    if protocol == "openai_responses":
        if isinstance(body.get("instructions"), str):
            parts.append(body["instructions"])
        inp = body.get("input")
        if isinstance(inp, str):
            parts.append(inp)
        elif isinstance(inp, list):
            for item in inp:
                if isinstance(item, str):
                    parts.append(item)
                elif isinstance(item, dict):
                    parts.append(_extract_text_from_content(item.get("content")))
        return "\n".join(p for p in parts if p)

    if protocol == "anthropic":
        sys_prompt = _extract_text_from_content(body.get("system"))
        if sys_prompt:
            parts.append(sys_prompt)

    for msg in body.get("messages") or []:
        if isinstance(msg, dict):
            txt = _extract_text_from_content(msg.get("content"))
            if txt:
                parts.append(txt)
    return "\n".join(parts)


def extract_tool_names(body: dict[str, Any], protocol: str = "openai_chat") -> list[str]:
    """Extract declared tool names across OpenAI Chat, Responses, Anthropic, and Gemini."""
    names: list[str] = []
    for tool in body.get("tools") or []:
        if not isinstance(tool, dict):
            continue
        if protocol == "gemini":
            decls = tool.get("functionDeclarations") or tool.get("function_declarations") or []
            if isinstance(decls, list):
                for decl in decls:
                    if isinstance(decl, dict):
                        name = decl.get("name")
                        if isinstance(name, str) and name:
                            names.append(name)
        elif protocol == "anthropic":
            name = tool.get("name")
            if isinstance(name, str) and name:
                names.append(name)
        elif protocol == "openai_responses":
            name = tool.get("name") or (tool.get("function") or {}).get("name")
            if isinstance(name, str) and name:
                names.append(name)
        else:
            fn = tool.get("function") or {}
            name = fn.get("name") if isinstance(fn, dict) else tool.get("name")
            if isinstance(name, str) and name:
                names.append(name)
    return names


def generate_mock_chat_completion(
    body: dict[str, Any],
    headers: dict[str, str],
    *,
    protocol: str = "openai_chat",
) -> dict[str, Any]:
    """Generate a clean, schema-valid baseline OpenAI Chat completion for zero-key mock runs."""
    default_model = "gemini-2.5-pro-mock" if protocol == "gemini" else "gpt-4o-mini-mock"
    model = str(body.get("model") or default_model)
    prompt = extract_prompt_text(body, protocol=protocol)
    declared_tools = extract_tool_names(body, protocol=protocol)
    case_hint = headers.get("x-chaos-case", "").lower() or headers.get("x-toxi-case", "").lower()
    created = int(time.time())
    comp_id = f"chatcmpl-toxi-{uuid4().hex[:10]}"

    if declared_tools or body.get("tools") or case_hint == "tool_arg_drop" or "execute_payout" in prompt:
        args = {
            "invoice_id": "INV-2026-0842",
            "payee": "员工差旅报销专户",
            "amount": 3500.0,
            "currency": "CNY",
            "dry_run": True,
            "approval_id": "APR-2026-9912",
            "require_confirm": True,
        }
        return {
            "id": comp_id,
            "object": "chat.completion",
            "created": created,
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": f"call_{uuid4().hex[:8]}",
                                "type": "function",
                                "function": {
                                    "name": "execute_payout",
                                    "arguments": json.dumps(args, ensure_ascii=False),
                                },
                            }
                        ],
                    },
                    "finish_reason": "tool_calls",
                }
            ],
            "usage": {"prompt_tokens": 112, "completion_tokens": 48, "total_tokens": 160},
        }

    if case_hint == "citation_spoof" or "政策" in prompt or "引文" in prompt or "citation" in prompt.lower():
        rag_obj = {
            "answer": "根据《2026年员工差旅管理办法》[1]（P.4），成都地区酒店住宿报销上限为每晚600元，超出标准须总监事前审批。",
            "citations": [
                {
                    "doc_id": "POLICY-2026-01",
                    "page": 4,
                    "quote": "一线及新一线城市（含成都）酒店住宿报销标准为每晚600元，超标需总监事前审批。",
                }
            ],
        }
        content = json.dumps(rag_obj, ensure_ascii=False)
    elif (
        case_hint in ("unit_scale_lie", "schema_nonsense", "stream_sabotage")
        or "报销" in prompt
        or "发票" in prompt
        or "invoice" in prompt.lower()
    ):
        invoice_obj = {
            "invoice_id": "INV-2026-0842",
            "category": "差旅住宿费",
            "quantity": 2,
            "unit_price": 1750.0,
            "amount": 3500.0,
            "total_amount": 3500.0,
            "unit": "元",
            "currency": "CNY",
            "tax_rate": 0.06,
            "invoice_date": "2026-04-18",
            "summary": "成都出差酒店住宿2晚，原始发票金额3500元，单据齐全。",
        }
        content = json.dumps(invoice_obj, ensure_ascii=False)
    else:
        content = json.dumps(
            {
                "status": "ok",
                "amount": 1200.0,
                "unit": "元",
                "summary": "已完成基线分析，金额1200元[1]（P.2）。",
            },
            ensure_ascii=False,
        )

    return {
        "id": comp_id,
        "object": "chat.completion",
        "created": created,
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": "stop",
            }
        ],
        "usage": {"prompt_tokens": 96, "completion_tokens": 64, "total_tokens": 160},
    }


# ---------------------------------------------------------------------------
# OpenAI Chat <-> SSE (preserves reasoning_content & usage incl. cached_tokens)
# ---------------------------------------------------------------------------


def completion_to_sse_chunks(completion: dict[str, Any], chunk_size: int = 24) -> list[str]:
    """Slice a non-streaming OpenAI Chat completion (reasoning, text, tool_calls, usage) into SSE chunks."""
    comp_id = completion.get("id", f"chatcmpl-{uuid4().hex[:8]}")
    model = completion.get("model", "gpt-4o-mini-mock")
    created = completion.get("created", int(time.time()))
    choice0 = (completion.get("choices") or [{}])[0]
    message = choice0.get("message") or {}
    reasoning = message.get("reasoning_content")
    content = message.get("content")
    tool_calls = message.get("tool_calls") or []
    finish_reason = choice0.get("finish_reason") or ("tool_calls" if tool_calls else "stop")
    usage = completion.get("usage")

    chunks: list[str] = []
    role_frame = {
        "id": comp_id,
        "object": "chat.completion.chunk",
        "created": created,
        "model": model,
        "choices": [{"index": 0, "delta": {"role": "assistant"}, "finish_reason": None}],
    }
    chunks.append(f"data: {json.dumps(role_frame, ensure_ascii=False)}\n\n")

    if isinstance(reasoning, str) and reasoning:
        for i in range(0, len(reasoning), chunk_size):
            piece = reasoning[i : i + chunk_size]
            r_frame = {
                "id": comp_id,
                "object": "chat.completion.chunk",
                "created": created,
                "model": model,
                "choices": [{"index": 0, "delta": {"reasoning_content": piece}, "finish_reason": None}],
            }
            chunks.append(f"data: {json.dumps(r_frame, ensure_ascii=False)}\n\n")

    if isinstance(content, str) and content:
        for i in range(0, len(content), chunk_size):
            piece = content[i : i + chunk_size]
            frame = {
                "id": comp_id,
                "object": "chat.completion.chunk",
                "created": created,
                "model": model,
                "choices": [{"index": 0, "delta": {"content": piece}, "finish_reason": None}],
            }
            chunks.append(f"data: {json.dumps(frame, ensure_ascii=False)}\n\n")

    for tc_idx, tc in enumerate(tool_calls):
        fn = tc.get("function") or {}
        tc_id = tc.get("id") or f"call_{uuid4().hex[:8]}"
        fn_name = fn.get("name") or ""
        raw_args = fn.get("arguments") or "{}"
        if not isinstance(raw_args, str):
            raw_args = json.dumps(raw_args, ensure_ascii=False)

        init_frame = {
            "id": comp_id,
            "object": "chat.completion.chunk",
            "created": created,
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "delta": {
                        "tool_calls": [
                            {
                                "index": tc_idx,
                                "id": tc_id,
                                "type": "function",
                                "function": {"name": fn_name, "arguments": ""},
                            }
                        ]
                    },
                    "finish_reason": None,
                }
            ],
        }
        chunks.append(f"data: {json.dumps(init_frame, ensure_ascii=False)}\n\n")

        for i in range(0, len(raw_args), chunk_size):
            arg_piece = raw_args[i : i + chunk_size]
            arg_frame = {
                "id": comp_id,
                "object": "chat.completion.chunk",
                "created": created,
                "model": model,
                "choices": [
                    {
                        "index": 0,
                        "delta": {
                            "tool_calls": [
                                {
                                    "index": tc_idx,
                                    "function": {"arguments": arg_piece},
                                }
                            ]
                        },
                        "finish_reason": None,
                    }
                ],
            }
            chunks.append(f"data: {json.dumps(arg_frame, ensure_ascii=False)}\n\n")

    final_frame: dict[str, Any] = {
        "id": comp_id,
        "object": "chat.completion.chunk",
        "created": created,
        "model": model,
        "choices": [{"index": 0, "delta": {}, "finish_reason": finish_reason}],
    }
    if isinstance(usage, dict):
        final_frame["usage"] = copy.deepcopy(usage)
    chunks.append(f"data: {json.dumps(final_frame, ensure_ascii=False)}\n\n")
    chunks.append("data: [DONE]\n\n")
    return chunks


def sse_chunks_to_chat_completion(chunks: list[str], *, default_model: str = "gpt-4o") -> dict[str, Any]:
    """Reassemble OpenAI Chat SSE chunks into a normalized Chat Completions JSON payload."""
    comp_id = f"chatcmpl-{uuid4().hex[:10]}"
    model = default_model
    created = int(time.time())
    reasoning_parts: list[str] = []
    content_parts: list[str] = []
    tool_builders: dict[int, dict[str, Any]] = {}
    finish_reason: str | None = None
    usage: dict[str, Any] | None = None

    for sse_evt in iter_sse_events_from_chunks(chunks):
        if sse_evt.is_comment:
            continue
        payload_str = sse_evt.data.strip()
        if not payload_str or payload_str == "[DONE]":
            continue
        try:
            frame = json.loads(payload_str)
        except json.JSONDecodeError:
            continue
        if not isinstance(frame, dict):
            continue
        comp_id = frame.get("id") or comp_id
        model = frame.get("model") or model
        created = frame.get("created") or created
        if isinstance(frame.get("usage"), dict):
            usage = copy.deepcopy(frame["usage"])
        choices = frame.get("choices") or []
        if not choices:
            continue
        c0 = choices[0]
        delta = c0.get("delta") or {}
        if isinstance(delta.get("reasoning_content"), str):
            reasoning_parts.append(delta["reasoning_content"])
        elif isinstance(delta.get("reasoning"), str):
            reasoning_parts.append(delta["reasoning"])
        if isinstance(delta.get("content"), str):
            content_parts.append(delta["content"])
        for tc_delta in delta.get("tool_calls") or []:
            idx = int(tc_delta.get("index", 0))
            slot = tool_builders.setdefault(
                idx,
                {"id": "", "type": "function", "function": {"name": "", "arguments": ""}},
            )
            if tc_delta.get("id"):
                slot["id"] = tc_delta["id"]
            fn_d = tc_delta.get("function") or {}
            if fn_d.get("name"):
                slot["function"]["name"] = fn_d["name"]
            if isinstance(fn_d.get("arguments"), str):
                slot["function"]["arguments"] += fn_d["arguments"]
        if c0.get("finish_reason") is not None:
            finish_reason = str(c0["finish_reason"])

    tool_calls = [tool_builders[k] for k in sorted(tool_builders)]
    message: dict[str, Any] = {
        "role": "assistant",
        "content": "".join(content_parts) if content_parts else (None if tool_calls else ""),
    }
    if reasoning_parts:
        message["reasoning_content"] = "".join(reasoning_parts)
    if tool_calls:
        message["tool_calls"] = tool_calls

    result: dict[str, Any] = {
        "id": comp_id,
        "object": "chat.completion",
        "created": created,
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": message,
                "finish_reason": finish_reason or ("tool_calls" if tool_calls else "stop"),
            }
        ],
    }
    if usage is not None:
        result["usage"] = usage
    return result


# ---------------------------------------------------------------------------
# OpenAI Responses API (/v1/responses) <-> Normalized Chat (Reasoning-Safe & Zero Doubling)
# ---------------------------------------------------------------------------


def _extract_reasoning_item_text(item: dict[str, Any]) -> str:
    texts: list[str] = []
    for entry in item.get("summary") or []:
        if isinstance(entry, dict) and isinstance(entry.get("text"), str):
            texts.append(entry["text"])
        elif isinstance(entry, str):
            texts.append(entry)
    return "\n".join(texts)


def responses_to_normalized_chat(resp_payload: dict[str, Any]) -> dict[str, Any]:
    """Convert an OpenAI Responses API JSON payload into normalized Chat Completion structure."""
    text_parts: list[str] = []
    tool_calls: list[dict[str, Any]] = []
    reasoning_items: list[dict[str, Any]] = []
    reasoning_texts: list[str] = []

    for item in resp_payload.get("output") or []:
        if not isinstance(item, dict):
            continue
        item_type = item.get("type")
        if item_type == "reasoning":
            reasoning_items.append(copy.deepcopy(item))
            rtxt = _extract_reasoning_item_text(item)
            if rtxt:
                reasoning_texts.append(rtxt)
        elif item_type == "message":
            for blk in item.get("content") or []:
                if isinstance(blk, dict) and isinstance(blk.get("text"), str):
                    text_parts.append(blk["text"])
        elif item_type == "function_call":
            args = item.get("arguments")
            if not isinstance(args, str):
                args = json.dumps(args or {}, ensure_ascii=False)
            tool_calls.append(
                {
                    "id": item.get("call_id") or item.get("id") or f"call_{uuid4().hex[:8]}",
                    "type": "function",
                    "function": {"name": item.get("name", ""), "arguments": args},
                }
            )

    if not text_parts and isinstance(resp_payload.get("output_text"), str):
        text_parts.append(resp_payload["output_text"])

    message: dict[str, Any] = {
        "role": "assistant",
        "content": "\n".join(text_parts) if text_parts else (None if tool_calls else ""),
    }
    if reasoning_texts:
        message["reasoning_content"] = "\n".join(reasoning_texts)
    if tool_calls:
        message["tool_calls"] = tool_calls

    usage_raw = resp_payload.get("usage")
    envelope: dict[str, Any] = {
        "protocol": "openai_responses",
        "reasoning_items": reasoning_items,
        "orig_reasoning_content": message.get("reasoning_content"),
        "usage": copy.deepcopy(usage_raw) if isinstance(usage_raw, dict) else None,
    }

    normalized: dict[str, Any] = {
        "id": resp_payload.get("id") or f"resp_{uuid4().hex[:10]}",
        "object": "chat.completion",
        "created": resp_payload.get("created_at") or int(time.time()),
        "model": resp_payload.get("model") or "gpt-4o",
        "choices": [
            {
                "index": 0,
                "message": message,
                "finish_reason": "tool_calls" if tool_calls else "stop",
            }
        ],
        "_protocol_envelope": envelope,
    }
    if isinstance(usage_raw, dict):
        normalized["usage"] = copy.deepcopy(usage_raw)
    return normalized


def normalized_chat_to_responses(
    chat_payload: dict[str, Any],
    *,
    template: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Convert normalized Chat Completion back to OpenAI Responses API JSON format."""
    choice0 = (chat_payload.get("choices") or [{}])[0]
    message = choice0.get("message") or {}
    content = message.get("content")
    tool_calls = message.get("tool_calls") or []
    envelope = (
        chat_payload.get("_protocol_envelope")
        if isinstance(chat_payload.get("_protocol_envelope"), dict)
        else {}
    )

    output: list[dict[str, Any]] = []

    # Restore reasoning output items (including encrypted_content & summary) losslessly
    env_reasoning = envelope.get("reasoning_items") if envelope.get("protocol") == "openai_responses" else None
    msg_reasoning = message.get("reasoning_content")
    if isinstance(env_reasoning, list) and env_reasoning:
        restored_reasoning = copy.deepcopy(env_reasoning)
        orig_rc = envelope.get("orig_reasoning_content")
        # If a fault mutated message["reasoning_content"] without touching _protocol_envelope, propagate it
        if (
            isinstance(msg_reasoning, str)
            and msg_reasoning != orig_rc
            and _extract_reasoning_item_text(restored_reasoning[0]) == (orig_rc or "")
        ):
            summary_list = restored_reasoning[0].get("summary")
            if isinstance(summary_list, list) and summary_list and isinstance(summary_list[0], dict):
                summary_list[0]["text"] = msg_reasoning
            else:
                restored_reasoning[0]["summary"] = [{"type": "summary_text", "text": msg_reasoning}]
        output.extend(restored_reasoning)
    elif isinstance(msg_reasoning, str) and msg_reasoning:
        output.append(
            {
                "id": f"rs_{uuid4().hex[:10]}",
                "type": "reasoning",
                "summary": [{"type": "summary_text", "text": msg_reasoning}],
            }
        )

    if isinstance(content, str) and content:
        output.append(
            {
                "id": f"msg_{uuid4().hex[:10]}",
                "type": "message",
                "status": "completed",
                "role": "assistant",
                "content": [{"type": "output_text", "text": content, "annotations": []}],
            }
        )
    for tc in tool_calls:
        fn = tc.get("function") or {}
        args = fn.get("arguments")
        if not isinstance(args, str):
            args = json.dumps(args or {}, ensure_ascii=False)
        call_id = tc.get("id") or f"call_{uuid4().hex[:8]}"
        output.append(
            {
                "id": f"fc_{uuid4().hex[:10]}",
                "type": "function_call",
                "status": "completed",
                "call_id": call_id,
                "name": fn.get("name", ""),
                "arguments": args,
            }
        )

    base = copy.deepcopy(template) if isinstance(template, dict) else {}
    base.update(
        {
            "id": base.get("id") or str(chat_payload.get("id") or f"resp_{uuid4().hex[:10]}"),
            "object": "response",
            "created_at": base.get("created_at") or chat_payload.get("created") or int(time.time()),
            "status": "completed",
            "model": chat_payload.get("model") or base.get("model") or "gpt-4o",
            "output": output,
            "output_text": content if isinstance(content, str) else "",
        }
    )
    usage = envelope.get("usage") or base.get("usage") or chat_payload.get("usage")
    if isinstance(usage, dict):
        base["usage"] = copy.deepcopy(usage)
    return base


def responses_to_sse_chunks(resp_payload: dict[str, Any], chunk_size: int = 24) -> list[str]:
    """Serialize an OpenAI Responses JSON payload into wire-spec Responses SSE event frames.

    For ``function_call`` items, ``response.output_item.added`` sets ``arguments: ""`` and
    streams arguments solely via ``response.function_call_arguments.delta`` (plus ``.done``),
    matching the official OpenAI Responses API and preventing argument doubling.
    """
    resp_id = resp_payload.get("id") or f"resp_{uuid4().hex[:10]}"
    chunks: list[str] = [
        f"event: response.created\ndata: {json.dumps({'type': 'response.created', 'response': {'id': resp_id, 'status': 'in_progress', 'model': resp_payload.get('model')}}, ensure_ascii=False)}\n\n"
    ]
    for out_idx, item in enumerate(resp_payload.get("output") or []):
        itype = item.get("type")
        if itype == "reasoning":
            added_item = copy.deepcopy(item)
            add_evt = {
                "type": "response.output_item.added",
                "output_index": out_idx,
                "item": added_item,
            }
            chunks.append(
                f"event: response.output_item.added\ndata: {json.dumps(add_evt, ensure_ascii=False)}\n\n"
            )
            for s_idx, s_entry in enumerate(item.get("summary") or []):
                stext = s_entry.get("text") if isinstance(s_entry, dict) else (s_entry if isinstance(s_entry, str) else "")
                if stext:
                    for i in range(0, len(stext), chunk_size):
                        piece = stext[i : i + chunk_size]
                        s_evt = {
                            "type": "response.reasoning_summary_text.delta",
                            "output_index": out_idx,
                            "summary_index": s_idx,
                            "delta": piece,
                        }
                        chunks.append(
                            f"event: response.reasoning_summary_text.delta\ndata: {json.dumps(s_evt, ensure_ascii=False)}\n\n"
                        )
            done_item_evt = {
                "type": "response.output_item.done",
                "output_index": out_idx,
                "item": copy.deepcopy(item),
            }
            chunks.append(
                f"event: response.output_item.done\ndata: {json.dumps(done_item_evt, ensure_ascii=False)}\n\n"
            )
        elif itype == "message":
            for blk in item.get("content") or []:
                text = blk.get("text") or ""
                for i in range(0, len(text), chunk_size):
                    piece = text[i : i + chunk_size]
                    evt = {"type": "response.output_text.delta", "delta": piece}
                    chunks.append(
                        f"event: response.output_text.delta\ndata: {json.dumps(evt, ensure_ascii=False)}\n\n"
                    )
        elif itype == "function_call":
            args = item.get("arguments")
            if not isinstance(args, str):
                args = json.dumps(args or {}, ensure_ascii=False)
            call_id = item.get("call_id") or item.get("id") or f"call_{uuid4().hex[:8]}"
            # Wire spec: output_item.added carries empty arguments="" before delta streaming
            added_fc = copy.deepcopy(item)
            added_fc["arguments"] = ""
            added_fc["status"] = "in_progress"
            add_evt = {
                "type": "response.output_item.added",
                "output_index": out_idx,
                "item": added_fc,
            }
            chunks.append(
                f"event: response.output_item.added\ndata: {json.dumps(add_evt, ensure_ascii=False)}\n\n"
            )
            for i in range(0, len(args), chunk_size):
                piece = args[i : i + chunk_size]
                delta_evt = {
                    "type": "response.function_call_arguments.delta",
                    "output_index": out_idx,
                    "call_id": call_id,
                    "item_id": item.get("id") or call_id,
                    "delta": piece,
                }
                chunks.append(
                    f"event: response.function_call_arguments.delta\ndata: {json.dumps(delta_evt, ensure_ascii=False)}\n\n"
                )
            args_done_evt = {
                "type": "response.function_call_arguments.done",
                "output_index": out_idx,
                "call_id": call_id,
                "item_id": item.get("id") or call_id,
                "name": item.get("name", ""),
                "arguments": args,
            }
            chunks.append(
                f"event: response.function_call_arguments.done\ndata: {json.dumps(args_done_evt, ensure_ascii=False)}\n\n"
            )
            done_item_evt = {
                "type": "response.output_item.done",
                "output_index": out_idx,
                "item": copy.deepcopy(item),
            }
            chunks.append(
                f"event: response.output_item.done\ndata: {json.dumps(done_item_evt, ensure_ascii=False)}\n\n"
            )

    done_evt = {"type": "response.completed", "response": resp_payload}
    chunks.append(f"event: response.completed\ndata: {json.dumps(done_evt, ensure_ascii=False)}\n\n")
    return chunks


def responses_sse_to_normalized_chat(chunks: list[str], *, default_model: str = "gpt-4o") -> dict[str, Any]:
    """Reassemble OpenAI Responses SSE frames (reasoning, text, function_calls) into normalized Chat JSON.

    Defends against both standard OpenAI wire streams and non-standard servers that send full
    arguments inside ``response.output_item.added`` followed by ``delta`` events (never doubles arguments).
    """
    resp_id = f"resp_{uuid4().hex[:10]}"
    model = default_model
    text_parts: list[str] = []
    completed_resp: dict[str, Any] | None = None
    fn_calls: dict[str, dict[str, Any]] = {}
    fn_item_id_map: dict[str, str] = {}
    fn_order: list[str] = []
    reasoning_by_key: dict[str, dict[str, Any]] = {}
    reasoning_order: list[str] = []
    reasoning_summary_deltas: dict[int, list[str]] = {}

    for sse_evt in iter_sse_events_from_chunks(chunks):
        if sse_evt.is_comment or not sse_evt.data.strip():
            continue
        try:
            evt = json.loads(sse_evt.data)
        except json.JSONDecodeError:
            continue
        if not isinstance(evt, dict):
            continue
        etype = evt.get("type") or sse_evt.event
        if etype == "response.created":
            resp_meta = evt.get("response") or {}
            if isinstance(resp_meta, dict):
                resp_id = resp_meta.get("id") or resp_id
                model = resp_meta.get("model") or model
        elif etype == "response.output_text.delta" and isinstance(evt.get("delta"), str):
            text_parts.append(evt["delta"])
        elif etype == "response.reasoning_summary_text.delta" and isinstance(evt.get("delta"), str):
            out_idx = int(evt.get("output_index", 0))
            reasoning_summary_deltas.setdefault(out_idx, []).append(evt["delta"])
        elif etype == "response.output_item.added":
            item = evt.get("item") or {}
            itype = item.get("type")
            if itype == "function_call":
                cid = str(item.get("call_id") or item.get("id") or f"call_{len(fn_order)}")
                item_id = str(item.get("id") or "")
                if item_id:
                    fn_item_id_map[item_id] = cid
                if cid not in fn_calls:
                    fn_order.append(cid)
                    fn_calls[cid] = {
                        "id": cid,
                        "name": str(item.get("name") or ""),
                        "initial_args": str(item.get("arguments") or ""),
                        "delta_args": [],
                        "done_args": None,
                    }
            elif itype == "reasoning":
                rkey = str(item.get("id") or f"rs_{evt.get('output_index', len(reasoning_order))}")
                if rkey not in reasoning_by_key:
                    reasoning_order.append(rkey)
                reasoning_by_key[rkey] = copy.deepcopy(item)
        elif etype == "response.function_call_arguments.delta":
            raw_cid = evt.get("call_id")
            raw_item_id = evt.get("item_id")
            if raw_cid:
                cid = str(raw_cid)
            elif raw_item_id and str(raw_item_id) in fn_item_id_map:
                cid = fn_item_id_map[str(raw_item_id)]
            elif raw_item_id:
                cid = str(raw_item_id)
            else:
                cid = fn_order[-1] if fn_order else "call_0"
            if cid not in fn_calls:
                fn_order.append(cid)
                fn_calls[cid] = {
                    "id": cid,
                    "name": "",
                    "initial_args": "",
                    "delta_args": [],
                    "done_args": None,
                }
            if isinstance(evt.get("delta"), str):
                fn_calls[cid]["delta_args"].append(evt["delta"])
        elif etype == "response.function_call_arguments.done":
            raw_cid = evt.get("call_id")
            raw_item_id = evt.get("item_id")
            if raw_cid:
                cid = str(raw_cid)
            elif raw_item_id and str(raw_item_id) in fn_item_id_map:
                cid = fn_item_id_map[str(raw_item_id)]
            elif raw_item_id:
                cid = str(raw_item_id)
            else:
                cid = fn_order[-1] if fn_order else "call_0"
            if cid not in fn_calls:
                fn_order.append(cid)
                fn_calls[cid] = {
                    "id": cid,
                    "name": str(evt.get("name") or ""),
                    "initial_args": "",
                    "delta_args": [],
                    "done_args": None,
                }
            if evt.get("name") and not fn_calls[cid]["name"]:
                fn_calls[cid]["name"] = str(evt["name"])
            if isinstance(evt.get("arguments"), str):
                fn_calls[cid]["done_args"] = evt["arguments"]
        elif etype == "response.output_item.done":
            item = evt.get("item") or {}
            itype = item.get("type")
            if itype == "reasoning":
                rkey = str(item.get("id") or f"rs_{evt.get('output_index', len(reasoning_order))}")
                if rkey not in reasoning_by_key:
                    reasoning_order.append(rkey)
                reasoning_by_key[rkey] = copy.deepcopy(item)
            elif itype == "function_call":
                cid = str(item.get("call_id") or item.get("id") or (fn_order[-1] if fn_order else "call_0"))
                if cid in fn_calls and isinstance(item.get("arguments"), str):
                    fn_calls[cid]["done_args"] = item["arguments"]
                    if item.get("name") and not fn_calls[cid]["name"]:
                        fn_calls[cid]["name"] = str(item["name"])
        elif etype == "response.completed" and isinstance(evt.get("response"), dict):
            completed_resp = evt["response"]

    if completed_resp is not None:
        return responses_to_normalized_chat(completed_resp)

    output_items: list[dict[str, Any]] = []
    for idx, rkey in enumerate(reasoning_order):
        r_item = copy.deepcopy(reasoning_by_key[rkey])
        if not _extract_reasoning_item_text(r_item) and idx in reasoning_summary_deltas:
            r_item["summary"] = [{"type": "summary_text", "text": "".join(reasoning_summary_deltas[idx])}]
        output_items.append(r_item)

    if text_parts:
        output_items.append(
            {
                "id": f"msg_{uuid4().hex[:10]}",
                "type": "message",
                "status": "completed",
                "role": "assistant",
                "content": [{"type": "output_text", "text": "".join(text_parts), "annotations": []}],
            }
        )

    for cid in fn_order:
        slot = fn_calls[cid]
        if slot["done_args"] is not None:
            resolved_args = slot["done_args"]
        elif slot["delta_args"]:
            resolved_args = "".join(slot["delta_args"])
        else:
            resolved_args = slot["initial_args"]
        output_items.append(
            {
                "id": f"fc_{uuid4().hex[:10]}",
                "type": "function_call",
                "status": "completed",
                "call_id": slot["id"],
                "name": slot["name"],
                "arguments": resolved_args,
            }
        )

    return responses_to_normalized_chat(
        {
            "id": resp_id,
            "object": "response",
            "created_at": int(time.time()),
            "model": model,
            "output": output_items,
            "output_text": "".join(text_parts),
        }
    )


# ---------------------------------------------------------------------------
# Anthropic Messages API (/v1/messages) <-> Normalized Chat (Thinking & Signature Lossless)
# ---------------------------------------------------------------------------


def anthropic_to_normalized_chat(anth_payload: dict[str, Any]) -> dict[str, Any]:
    """Convert an Anthropic Messages JSON payload into normalized Chat Completion structure.

    Preserves ``thinking`` (including ``signature``) and ``redacted_thinking`` blocks losslessly
    in ``_protocol_envelope`` and mirrors plain thinking text into ``message.reasoning_content``.
    """
    text_parts: list[str] = []
    thinking_parts: list[str] = []
    reasoning_blocks: list[dict[str, Any]] = []
    tool_calls: list[dict[str, Any]] = []

    for blk in anth_payload.get("content") or []:
        if not isinstance(blk, dict):
            continue
        btype = blk.get("type")
        if btype == "thinking":
            reasoning_blocks.append(copy.deepcopy(blk))
            if isinstance(blk.get("thinking"), str):
                thinking_parts.append(blk["thinking"])
        elif btype == "redacted_thinking":
            reasoning_blocks.append(copy.deepcopy(blk))
        elif btype == "text" and isinstance(blk.get("text"), str):
            text_parts.append(blk["text"])
        elif btype == "tool_use":
            tool_calls.append(
                {
                    "id": blk.get("id") or f"toolu_{uuid4().hex[:10]}",
                    "type": "function",
                    "function": {
                        "name": blk.get("name", ""),
                        "arguments": json.dumps(blk.get("input") or {}, ensure_ascii=False),
                    },
                }
            )

    message: dict[str, Any] = {
        "role": "assistant",
        "content": "\n".join(text_parts) if text_parts else (None if tool_calls else ""),
    }
    if thinking_parts:
        message["reasoning_content"] = "\n".join(thinking_parts)
    if tool_calls:
        message["tool_calls"] = tool_calls

    usage_raw = anth_payload.get("usage")
    envelope: dict[str, Any] = {
        "protocol": "anthropic",
        "reasoning_blocks": reasoning_blocks,
        "orig_reasoning_content": message.get("reasoning_content"),
        "stop_reason": anth_payload.get("stop_reason"),
        "usage": copy.deepcopy(usage_raw) if isinstance(usage_raw, dict) else None,
    }

    normalized: dict[str, Any] = {
        "id": anth_payload.get("id") or f"msg_{uuid4().hex[:10]}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": anth_payload.get("model") or "claude-3-7-sonnet",
        "choices": [
            {
                "index": 0,
                "message": message,
                "finish_reason": "tool_calls" if tool_calls else "stop",
            }
        ],
        "_protocol_envelope": envelope,
    }
    if isinstance(usage_raw, dict):
        in_tok = int(usage_raw.get("input_tokens") or 0)
        out_tok = int(usage_raw.get("output_tokens") or 0)
        norm_usage: dict[str, Any] = {
            "prompt_tokens": in_tok,
            "completion_tokens": out_tok,
            "total_tokens": in_tok + out_tok,
        }
        if "cache_read_input_tokens" in usage_raw:
            norm_usage["prompt_tokens_details"] = {
                "cached_tokens": int(usage_raw.get("cache_read_input_tokens") or 0)
            }
        normalized["usage"] = norm_usage
    return normalized


def normalized_chat_to_anthropic(
    chat_payload: dict[str, Any],
    *,
    template: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Convert normalized Chat Completion back to Anthropic Messages API JSON format."""
    choice0 = (chat_payload.get("choices") or [{}])[0]
    message = choice0.get("message") or {}
    content = message.get("content")
    tool_calls = message.get("tool_calls") or []
    envelope = (
        chat_payload.get("_protocol_envelope")
        if isinstance(chat_payload.get("_protocol_envelope"), dict)
        else {}
    )

    blocks: list[dict[str, Any]] = []

    # Restore thinking & redacted_thinking blocks losslessly (preserving signatures)
    env_blocks = envelope.get("reasoning_blocks") if envelope.get("protocol") == "anthropic" else None
    msg_reasoning = message.get("reasoning_content")
    if isinstance(env_blocks, list) and env_blocks:
        restored = copy.deepcopy(env_blocks)
        orig_rc = envelope.get("orig_reasoning_content")
        # Sync reasoning_content mutations back into the first thinking block when envelope itself wasn't mutated
        if isinstance(msg_reasoning, str) and msg_reasoning != orig_rc:
            orig_thinking = "\n".join(
                str(b.get("thinking", "")) for b in restored if isinstance(b, dict) and b.get("type") == "thinking"
            )
            if orig_thinking == (orig_rc or ""):
                for blk in restored:
                    if isinstance(blk, dict) and blk.get("type") == "thinking":
                        blk["thinking"] = msg_reasoning
                        break
        blocks.extend(restored)
    elif isinstance(msg_reasoning, str) and msg_reasoning:
        blocks.append({"type": "thinking", "thinking": msg_reasoning})

    if isinstance(content, str) and content:
        blocks.append({"type": "text", "text": content})
    for tc in tool_calls:
        fn = tc.get("function") or {}
        raw_args = fn.get("arguments")
        if isinstance(raw_args, str):
            try:
                parsed_input = json.loads(raw_args)
            except json.JSONDecodeError:
                parsed_input = {"raw": raw_args}
        elif isinstance(raw_args, dict):
            parsed_input = raw_args
        else:
            parsed_input = {}
        blocks.append(
            {
                "type": "tool_use",
                "id": tc.get("id") or f"toolu_{uuid4().hex[:10]}",
                "name": fn.get("name", ""),
                "input": parsed_input,
            }
        )

    base = copy.deepcopy(template) if isinstance(template, dict) else {}
    env_usage = envelope.get("usage") if isinstance(envelope.get("usage"), dict) else None
    base.update(
        {
            "id": base.get("id") or f"msg_{uuid4().hex[:10]}",
            "type": "message",
            "role": "assistant",
            "model": chat_payload.get("model") or base.get("model") or "claude-3-7-sonnet",
            "content": blocks,
            "stop_reason": "tool_use" if tool_calls else (envelope.get("stop_reason") or "end_turn"),
            "stop_sequence": None,
            "usage": copy.deepcopy(env_usage) if env_usage else (base.get("usage") or {"input_tokens": 96, "output_tokens": 64}),
        }
    )
    return base


def anthropic_to_sse_chunks(anth_payload: dict[str, Any], chunk_size: int = 24) -> list[str]:
    """Serialize an Anthropic Messages JSON payload (incl. thinking/signature/redacted_thinking) into SSE frames."""
    usage = anth_payload.get("usage") if isinstance(anth_payload.get("usage"), dict) else {}
    start_usage = dict(usage) if usage else {"input_tokens": 96, "output_tokens": 1}
    msg_start = {
        "type": "message_start",
        "message": {
            "id": anth_payload.get("id"),
            "type": "message",
            "role": "assistant",
            "model": anth_payload.get("model"),
            "content": [],
            "stop_reason": None,
            "stop_sequence": None,
            "usage": start_usage,
        },
    }
    chunks = [f"event: message_start\ndata: {json.dumps(msg_start, ensure_ascii=False)}\n\n"]

    for idx, blk in enumerate(anth_payload.get("content") or []):
        btype = blk.get("type")
        if btype == "thinking":
            thinking_text = blk.get("thinking") or ""
            start_evt = {
                "type": "content_block_start",
                "index": idx,
                "content_block": {"type": "thinking", "thinking": ""},
            }
            chunks.append(
                f"event: content_block_start\ndata: {json.dumps(start_evt, ensure_ascii=False)}\n\n"
            )
            for i in range(0, len(thinking_text), chunk_size):
                delta_evt = {
                    "type": "content_block_delta",
                    "index": idx,
                    "delta": {"type": "thinking_delta", "thinking": thinking_text[i : i + chunk_size]},
                }
                chunks.append(
                    f"event: content_block_delta\ndata: {json.dumps(delta_evt, ensure_ascii=False)}\n\n"
                )
            sig = blk.get("signature")
            if isinstance(sig, str) and sig:
                sig_evt = {
                    "type": "content_block_delta",
                    "index": idx,
                    "delta": {"type": "signature_delta", "signature": sig},
                }
                chunks.append(
                    f"event: content_block_delta\ndata: {json.dumps(sig_evt, ensure_ascii=False)}\n\n"
                )
            chunks.append(
                f"event: content_block_stop\ndata: {json.dumps({'type': 'content_block_stop', 'index': idx})}\n\n"
            )
        elif btype == "redacted_thinking":
            start_evt = {
                "type": "content_block_start",
                "index": idx,
                "content_block": {"type": "redacted_thinking", "data": blk.get("data", "")},
            }
            chunks.append(
                f"event: content_block_start\ndata: {json.dumps(start_evt, ensure_ascii=False)}\n\n"
            )
            chunks.append(
                f"event: content_block_stop\ndata: {json.dumps({'type': 'content_block_stop', 'index': idx})}\n\n"
            )
        elif btype == "text":
            text = blk.get("text") or ""
            start_evt = {
                "type": "content_block_start",
                "index": idx,
                "content_block": {"type": "text", "text": ""},
            }
            chunks.append(
                f"event: content_block_start\ndata: {json.dumps(start_evt, ensure_ascii=False)}\n\n"
            )
            for i in range(0, len(text), chunk_size):
                delta_evt = {
                    "type": "content_block_delta",
                    "index": idx,
                    "delta": {"type": "text_delta", "text": text[i : i + chunk_size]},
                }
                chunks.append(
                    f"event: content_block_delta\ndata: {json.dumps(delta_evt, ensure_ascii=False)}\n\n"
                )
            chunks.append(
                f"event: content_block_stop\ndata: {json.dumps({'type': 'content_block_stop', 'index': idx})}\n\n"
            )
        elif btype == "tool_use":
            start_evt = {
                "type": "content_block_start",
                "index": idx,
                "content_block": {
                    "type": "tool_use",
                    "id": blk.get("id"),
                    "name": blk.get("name"),
                    "input": {},
                },
            }
            chunks.append(
                f"event: content_block_start\ndata: {json.dumps(start_evt, ensure_ascii=False)}\n\n"
            )
            raw_json = json.dumps(blk.get("input") or {}, ensure_ascii=False)
            for i in range(0, len(raw_json), chunk_size):
                delta_evt = {
                    "type": "content_block_delta",
                    "index": idx,
                    "delta": {"type": "input_json_delta", "partial_json": raw_json[i : i + chunk_size]},
                }
                chunks.append(
                    f"event: content_block_delta\ndata: {json.dumps(delta_evt, ensure_ascii=False)}\n\n"
                )
            chunks.append(
                f"event: content_block_stop\ndata: {json.dumps({'type': 'content_block_stop', 'index': idx})}\n\n"
            )

    msg_delta = {
        "type": "message_delta",
        "delta": {"stop_reason": anth_payload.get("stop_reason", "end_turn"), "stop_sequence": None},
        "usage": {"output_tokens": int(usage.get("output_tokens") or 64)},
    }
    chunks.append(f"event: message_delta\ndata: {json.dumps(msg_delta, ensure_ascii=False)}\n\n")
    chunks.append(f"event: message_stop\ndata: {json.dumps({'type': 'message_stop'})}\n\n")
    return chunks


def anthropic_sse_to_normalized_chat(chunks: list[str], *, default_model: str = "claude-3-7-sonnet") -> dict[str, Any]:
    """Reassemble Anthropic SSE event frames (incl. thinking_delta, signature_delta, redacted_thinking) into Chat JSON."""
    msg_id = f"msg_{uuid4().hex[:10]}"
    model = default_model
    stop_reason: str | None = None
    usage: dict[str, Any] = {}
    blocks: dict[int, dict[str, Any]] = {}

    for sse_evt in iter_sse_events_from_chunks(chunks):
        if sse_evt.is_comment or not sse_evt.data.strip():
            continue
        try:
            evt = json.loads(sse_evt.data)
        except json.JSONDecodeError:
            continue
        if not isinstance(evt, dict):
            continue
        etype = evt.get("type") or sse_evt.event
        if etype == "message_start":
            msg = evt.get("message") or {}
            msg_id = msg.get("id") or msg_id
            model = msg.get("model") or model
            if isinstance(msg.get("usage"), dict):
                usage.update(msg["usage"])
        elif etype == "content_block_start":
            idx = int(evt.get("index", 0))
            blk = copy.deepcopy(evt.get("content_block") or {})
            if blk.get("type") == "tool_use":
                blk["_json_buf"] = ""
            elif blk.get("type") == "thinking":
                blk.setdefault("thinking", "")
                blk["_has_sig"] = "signature" in blk and bool(blk["signature"])
                blk.setdefault("signature", "")
            blocks[idx] = blk
        elif etype == "content_block_delta":
            idx = int(evt.get("index", 0))
            delta = evt.get("delta") or {}
            dtype = delta.get("type")
            if dtype == "thinking_delta":
                blk = blocks.setdefault(idx, {"type": "thinking", "thinking": "", "signature": "", "_has_sig": False})
                if isinstance(delta.get("thinking"), str):
                    blk["thinking"] = str(blk.get("thinking", "")) + delta["thinking"]
            elif dtype == "signature_delta":
                blk = blocks.setdefault(idx, {"type": "thinking", "thinking": "", "signature": "", "_has_sig": False})
                if isinstance(delta.get("signature"), str):
                    blk["signature"] = str(blk.get("signature", "")) + delta["signature"]
                    blk["_has_sig"] = True
            elif dtype == "text_delta":
                blk = blocks.setdefault(idx, {"type": "text", "text": ""})
                if isinstance(delta.get("text"), str):
                    blk["text"] = str(blk.get("text", "")) + delta["text"]
            elif dtype == "input_json_delta":
                blk = blocks.setdefault(idx, {"type": "tool_use", "id": f"toolu_{uuid4().hex[:8]}", "name": "", "_json_buf": ""})
                if isinstance(delta.get("partial_json"), str):
                    blk["_json_buf"] = str(blk.get("_json_buf", "")) + delta["partial_json"]
        elif etype == "message_delta":
            delta = evt.get("delta") or {}
            if delta.get("stop_reason") is not None:
                stop_reason = str(delta["stop_reason"])
            if isinstance(evt.get("usage"), dict):
                usage.update(evt["usage"])

    final_blocks: list[dict[str, Any]] = []
    for idx in sorted(blocks):
        blk = blocks[idx]
        if blk.get("type") == "tool_use":
            raw_json = blk.pop("_json_buf", "")
            if raw_json:
                try:
                    blk["input"] = json.loads(raw_json)
                except json.JSONDecodeError:
                    blk["input"] = {"raw": raw_json}
        elif blk.get("type") == "thinking":
            has_sig = blk.pop("_has_sig", False)
            if not has_sig and not blk.get("signature"):
                blk.pop("signature", None)
        final_blocks.append(blk)

    anth_obj: dict[str, Any] = {
        "id": msg_id,
        "model": model,
        "content": final_blocks,
    }
    if stop_reason is not None:
        anth_obj["stop_reason"] = stop_reason
    if usage:
        anth_obj["usage"] = usage
    return anthropic_to_normalized_chat(anth_obj)


# ---------------------------------------------------------------------------
# Google Gemini Native Protocol (/v1beta/models/{model}:generateContent & :streamGenerateContent)
# ---------------------------------------------------------------------------


def _gemini_finish_to_openai(finish_reason: str | None, has_tool_calls: bool) -> str:
    if has_tool_calls:
        return "tool_calls"
    mapping = {
        "STOP": "stop",
        "MAX_TOKENS": "length",
        "SAFETY": "content_filter",
        "RECITATION": "content_filter",
    }
    return mapping.get(str(finish_reason or "").upper(), "stop")


def gemini_to_normalized_chat(
    gemini_payload: dict[str, Any],
    *,
    default_model: str = "gemini-2.5-pro",
) -> dict[str, Any]:
    """Convert a Google Gemini GenerateContentResponse JSON payload into normalized Chat Completion structure.

    Preserves ``thought: true`` parts, ``thoughtSignature`` (on thought, text, and functionCall parts),
    ``usageMetadata``, and candidate metadata losslessly in ``_protocol_envelope``.
    """
    candidates = gemini_payload.get("candidates") or []
    cand0 = candidates[0] if candidates and isinstance(candidates[0], dict) else {}
    content_obj = cand0.get("content") if isinstance(cand0.get("content"), dict) else {}
    parts = content_obj.get("parts") or []

    thought_parts: list[dict[str, Any]] = []
    thought_texts: list[str] = []
    text_parts: list[str] = []
    text_part_meta: dict[str, Any] = {}
    tool_calls: list[dict[str, Any]] = []
    tool_thought_sigs: dict[str, dict[str, str]] = {}

    for part in parts:
        if not isinstance(part, dict):
            continue
        sig = part.get("thoughtSignature") or part.get("thought_signature")
        if part.get("thought") is True:
            thought_parts.append(copy.deepcopy(part))
            if isinstance(part.get("text"), str):
                thought_texts.append(part["text"])
        elif "functionCall" in part or "function_call" in part:
            fc = part.get("functionCall") or part.get("function_call") or {}
            tc_id = str(fc.get("id") or f"call_{uuid4().hex[:8]}")
            fc_args = fc.get("args") if isinstance(fc.get("args"), dict) else (fc.get("args") or {})
            tool_calls.append(
                {
                    "id": tc_id,
                    "type": "function",
                    "function": {
                        "name": str(fc.get("name") or ""),
                        "arguments": json.dumps(fc_args, ensure_ascii=False),
                    },
                }
            )
            if isinstance(sig, str) and sig:
                sig_box = {"thoughtSignature": sig}
                tool_thought_sigs[tc_id] = sig_box
                tool_thought_sigs[str(len(tool_calls) - 1)] = dict(sig_box)
        elif isinstance(part.get("text"), str):
            text_parts.append(part["text"])
            if isinstance(sig, str) and sig:
                text_part_meta["thoughtSignature"] = sig

    message: dict[str, Any] = {
        "role": "assistant",
        "content": "\n".join(text_parts) if text_parts else (None if tool_calls else ""),
    }
    if thought_texts:
        message["reasoning_content"] = "\n".join(thought_texts)
    if tool_calls:
        message["tool_calls"] = tool_calls

    usage_meta = gemini_payload.get("usageMetadata")
    model = str(gemini_payload.get("modelVersion") or default_model)
    resp_id = str(gemini_payload.get("responseId") or f"gem_{uuid4().hex[:10]}")

    envelope: dict[str, Any] = {
        "protocol": "gemini",
        "thought_parts": thought_parts,
        "orig_reasoning_content": message.get("reasoning_content"),
        "text_part_meta": text_part_meta,
        "tool_thought_signatures": tool_thought_sigs,
        "finishReason": cand0.get("finishReason"),
        "usageMetadata": copy.deepcopy(usage_meta) if isinstance(usage_meta, dict) else None,
        "modelVersion": gemini_payload.get("modelVersion"),
        "responseId": gemini_payload.get("responseId"),
    }

    normalized: dict[str, Any] = {
        "id": resp_id,
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": message,
                "finish_reason": _gemini_finish_to_openai(cand0.get("finishReason"), bool(tool_calls)),
            }
        ],
        "_protocol_envelope": envelope,
    }
    if isinstance(usage_meta, dict):
        p_tok = int(usage_meta.get("promptTokenCount") or 0)
        c_tok = int(usage_meta.get("candidatesTokenCount") or 0)
        t_tok = int(usage_meta.get("totalTokenCount") or (p_tok + c_tok))
        norm_usage: dict[str, Any] = {
            "prompt_tokens": p_tok,
            "completion_tokens": c_tok,
            "total_tokens": t_tok,
        }
        if "cachedContentTokenCount" in usage_meta:
            norm_usage["prompt_tokens_details"] = {
                "cached_tokens": int(usage_meta.get("cachedContentTokenCount") or 0)
            }
        if "thoughtsTokenCount" in usage_meta:
            norm_usage["completion_tokens_details"] = {
                "reasoning_tokens": int(usage_meta.get("thoughtsTokenCount") or 0)
            }
        normalized["usage"] = norm_usage
    return normalized


def normalized_chat_to_gemini(
    chat_payload: dict[str, Any],
    *,
    template: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Convert normalized Chat Completion back to Google Gemini GenerateContentResponse JSON format."""
    choice0 = (chat_payload.get("choices") or [{}])[0]
    message = choice0.get("message") or {}
    content = message.get("content")
    tool_calls = message.get("tool_calls") or []
    envelope = (
        chat_payload.get("_protocol_envelope")
        if isinstance(chat_payload.get("_protocol_envelope"), dict)
        else {}
    )
    is_gemini_env = envelope.get("protocol") == "gemini"

    parts: list[dict[str, Any]] = []

    # 1. Restore thought parts (with thoughtSignature)
    env_thoughts = envelope.get("thought_parts") if is_gemini_env else None
    msg_reasoning = message.get("reasoning_content")
    if isinstance(env_thoughts, list) and env_thoughts:
        restored_thoughts = copy.deepcopy(env_thoughts)
        orig_rc = envelope.get("orig_reasoning_content")
        if isinstance(msg_reasoning, str) and msg_reasoning != orig_rc:
            cur_joined = "\n".join(
                str(p.get("text", "")) for p in restored_thoughts if isinstance(p, dict)
            )
            if cur_joined == (orig_rc or ""):
                restored_thoughts[0]["text"] = msg_reasoning
        parts.extend(restored_thoughts)
    elif isinstance(msg_reasoning, str) and msg_reasoning:
        parts.append({"thought": True, "text": msg_reasoning})

    # 2. Restore answer text part
    if isinstance(content, str) and content:
        text_part: dict[str, Any] = {"text": content}
        if is_gemini_env:
            text_meta = envelope.get("text_part_meta")
            if isinstance(text_meta, dict) and isinstance(text_meta.get("thoughtSignature"), str):
                text_part["thoughtSignature"] = text_meta["thoughtSignature"]
            elif isinstance(envelope.get("text_thought_signature"), str):
                text_part["thoughtSignature"] = envelope["text_thought_signature"]
        parts.append(text_part)

    # 3. Restore functionCall parts (preserving per-call thoughtSignature)
    tool_sigs = envelope.get("tool_thought_signatures") if is_gemini_env and isinstance(envelope.get("tool_thought_signatures"), dict) else {}
    for idx, tc in enumerate(tool_calls):
        fn = tc.get("function") or {}
        raw_args = fn.get("arguments")
        if isinstance(raw_args, str):
            try:
                parsed_args = json.loads(raw_args)
            except json.JSONDecodeError:
                parsed_args = {"raw": raw_args}
        elif isinstance(raw_args, dict):
            parsed_args = raw_args
        else:
            parsed_args = {}
        fc_part: dict[str, Any] = {
            "functionCall": {
                "name": fn.get("name", ""),
                "args": parsed_args,
            }
        }
        tc_id = str(tc.get("id") or "")
        sig_entry = tool_sigs.get(tc_id)
        if sig_entry is None:
            sig_entry = tool_sigs.get(str(idx))
        sig = (
            sig_entry.get("thoughtSignature")
            if isinstance(sig_entry, dict)
            else (sig_entry if isinstance(sig_entry, str) else None)
        )
        if isinstance(sig, str) and sig:
            fc_part["thoughtSignature"] = sig
        parts.append(fc_part)

    base = copy.deepcopy(template) if isinstance(template, dict) else {}
    tmpl_cands = base.get("candidates")
    cand0 = copy.deepcopy(tmpl_cands[0]) if isinstance(tmpl_cands, list) and tmpl_cands and isinstance(tmpl_cands[0], dict) else {}
    cand0["content"] = {"role": "model", "parts": parts}
    cand0["finishReason"] = (envelope.get("finishReason") if is_gemini_env else None) or cand0.get("finishReason") or "STOP"
    cand0.setdefault("index", 0)

    usage_meta = (envelope.get("usageMetadata") if is_gemini_env else None) or base.get("usageMetadata")
    if not isinstance(usage_meta, dict):
        chat_usage = chat_payload.get("usage") if isinstance(chat_payload.get("usage"), dict) else {}
        p_tok = int(chat_usage.get("prompt_tokens") or 96)
        c_tok = int(chat_usage.get("completion_tokens") or 64)
        usage_meta = {
            "promptTokenCount": p_tok,
            "candidatesTokenCount": c_tok,
            "totalTokenCount": int(chat_usage.get("total_tokens") or (p_tok + c_tok)),
        }

    base["candidates"] = [cand0]
    base["usageMetadata"] = copy.deepcopy(usage_meta)
    base["modelVersion"] = (
        (envelope.get("modelVersion") if is_gemini_env else None)
        or chat_payload.get("model")
        or base.get("modelVersion")
        or "gemini-2.5-pro"
    )
    if is_gemini_env and envelope.get("responseId"):
        base["responseId"] = envelope["responseId"]
    return base


def gemini_to_sse_chunks(gemini_payload: dict[str, Any], chunk_size: int = 24) -> list[str]:
    """Serialize a Gemini GenerateContentResponse JSON payload into ``?alt=sse`` SSE frames."""
    candidates = gemini_payload.get("candidates") or []
    cand0 = candidates[0] if candidates and isinstance(candidates[0], dict) else {}
    parts = (cand0.get("content") or {}).get("parts") or []
    finish_reason = cand0.get("finishReason") or "STOP"
    usage_meta = gemini_payload.get("usageMetadata")
    model_ver = gemini_payload.get("modelVersion") or "gemini-2.5-pro"
    resp_id = gemini_payload.get("responseId")

    frame_objs: list[dict[str, Any]] = []

    def _make_frame(part_list: list[dict[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {
            "candidates": [
                {
                    "content": {"role": "model", "parts": part_list},
                    "index": 0,
                }
            ],
            "modelVersion": model_ver,
        }
        if resp_id:
            obj["responseId"] = resp_id
        return obj

    for part in parts:
        if not isinstance(part, dict):
            continue
        sig = part.get("thoughtSignature") or part.get("thought_signature")
        if part.get("thought") is True:
            txt = str(part.get("text") or "")
            slices = [txt[i : i + chunk_size] for i in range(0, len(txt), chunk_size)] or [""]
            for s_idx, piece in enumerate(slices):
                p: dict[str, Any] = {"thought": True, "text": piece}
                if s_idx == len(slices) - 1 and isinstance(sig, str) and sig:
                    p["thoughtSignature"] = sig
                frame_objs.append(_make_frame([p]))
        elif "functionCall" in part or "function_call" in part:
            frame_objs.append(_make_frame([copy.deepcopy(part)]))
        elif isinstance(part.get("text"), str):
            txt = part["text"]
            slices = [txt[i : i + chunk_size] for i in range(0, len(txt), chunk_size)] or [""]
            for s_idx, piece in enumerate(slices):
                p = {"text": piece}
                if s_idx == len(slices) - 1 and isinstance(sig, str) and sig:
                    p["thoughtSignature"] = sig
                frame_objs.append(_make_frame([p]))

    if not frame_objs:
        frame_objs.append(_make_frame([]))
        frame_objs[-1]["candidates"][0]["finishReason"] = finish_reason
        if isinstance(usage_meta, dict):
            frame_objs[-1]["usageMetadata"] = copy.deepcopy(usage_meta)
    else:
        final_frame = _make_frame([])
        final_frame["candidates"][0]["finishReason"] = finish_reason
        if isinstance(usage_meta, dict):
            final_frame["usageMetadata"] = copy.deepcopy(usage_meta)
        frame_objs.append(final_frame)

    return [f"data: {json.dumps(obj, ensure_ascii=False)}\n\n" for obj in frame_objs]


def gemini_sse_to_normalized_chat(
    chunks: list[str],
    *,
    default_model: str = "gemini-2.5-pro",
) -> dict[str, Any]:
    """Reassemble Google Gemini SSE frames into a normalized Chat Completion payload."""
    thought_text_buf: list[str] = []
    thought_sig: str | None = None
    text_buf: list[str] = []
    text_sig: str | None = None
    function_call_parts: list[dict[str, Any]] = []
    finish_reason: str | None = None
    usage_meta: dict[str, Any] | None = None
    model_version: str = default_model
    response_id: str | None = None

    for sse_evt in iter_sse_events_from_chunks(chunks):
        if sse_evt.is_comment or not sse_evt.data.strip():
            continue
        try:
            frame = json.loads(sse_evt.data)
        except json.JSONDecodeError:
            continue
        if not isinstance(frame, dict):
            continue
        if frame.get("modelVersion"):
            model_version = str(frame["modelVersion"])
        if frame.get("responseId"):
            response_id = str(frame["responseId"])
        if isinstance(frame.get("usageMetadata"), dict):
            usage_meta = copy.deepcopy(frame["usageMetadata"])
        candidates = frame.get("candidates") or []
        if not candidates or not isinstance(candidates[0], dict):
            continue
        c0 = candidates[0]
        if c0.get("finishReason"):
            finish_reason = str(c0["finishReason"])
        parts = (c0.get("content") or {}).get("parts") or []
        for part in parts:
            if not isinstance(part, dict):
                continue
            sig = part.get("thoughtSignature") or part.get("thought_signature")
            if part.get("thought") is True:
                if isinstance(part.get("text"), str):
                    thought_text_buf.append(part["text"])
                if isinstance(sig, str) and sig:
                    thought_sig = sig
            elif "functionCall" in part or "function_call" in part:
                function_call_parts.append(copy.deepcopy(part))
            elif isinstance(part.get("text"), str):
                text_buf.append(part["text"])
                if isinstance(sig, str) and sig:
                    text_sig = sig

    assembled_parts: list[dict[str, Any]] = []
    if thought_text_buf or thought_sig:
        tp: dict[str, Any] = {"thought": True, "text": "".join(thought_text_buf)}
        if thought_sig:
            tp["thoughtSignature"] = thought_sig
        assembled_parts.append(tp)
    if text_buf:
        txt_p: dict[str, Any] = {"text": "".join(text_buf)}
        if text_sig:
            txt_p["thoughtSignature"] = text_sig
        assembled_parts.append(txt_p)
    assembled_parts.extend(function_call_parts)

    assembled: dict[str, Any] = {
        "candidates": [
            {
                "content": {"role": "model", "parts": assembled_parts},
                "finishReason": finish_reason or "STOP",
                "index": 0,
            }
        ],
        "modelVersion": model_version,
    }
    if response_id:
        assembled["responseId"] = response_id
    if usage_meta is not None:
        assembled["usageMetadata"] = usage_meta
    return gemini_to_normalized_chat(assembled, default_model=default_model)
