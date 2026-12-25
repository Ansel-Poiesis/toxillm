"""Multi-protocol adapters for OpenAI Chat, OpenAI Responses, and Anthropic Messages (JSON & SSE)."""

from __future__ import annotations

import json
import time
from typing import Any
from uuid import uuid4


def normalize_upstream_url(base_url: str, endpoint_path: str) -> str:
    """Join ``base_url`` and ``endpoint_path`` without duplicating ``/v1``."""
    base = base_url.strip().rstrip("/")
    path = "/" + endpoint_path.strip().lstrip("/")
    if base.endswith("/v1") and path.startswith("/v1/"):
        path = path[3:]
    return f"{base}{path}"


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
    return ""


def extract_prompt_text(body: dict[str, Any], protocol: str = "openai_chat") -> str:
    """Extract concatenated user/system prompt text across OpenAI Chat, Responses, and Anthropic."""
    parts: list[str] = []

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
    """Extract declared tool names across OpenAI Chat, Responses, and Anthropic."""
    names: list[str] = []
    for tool in body.get("tools") or []:
        if not isinstance(tool, dict):
            continue
        if protocol == "anthropic":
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
    model = str(body.get("model") or "gpt-4o-mini-mock")
    prompt = extract_prompt_text(body, protocol=protocol)
    case_hint = headers.get("x-chaos-case", "").lower() or headers.get("x-toxi-case", "").lower()
    created = int(time.time())
    comp_id = f"chatcmpl-toxi-{uuid4().hex[:10]}"

    if body.get("tools") or case_hint == "tool_arg_drop" or "execute_payout" in prompt:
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
            "answer": "根据《2026年员工差旅管理办法》[1]（P.4），成都地区酒店住宿报销上限为每晚600元，超出标准须总监事前审批[2]。",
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
# OpenAI Chat <-> SSE
# ---------------------------------------------------------------------------


def completion_to_sse_chunks(completion: dict[str, Any], chunk_size: int = 24) -> list[str]:
    """Slice a non-streaming OpenAI Chat completion (text and/or tool_calls) into SSE chunks."""
    comp_id = completion.get("id", f"chatcmpl-{uuid4().hex[:8]}")
    model = completion.get("model", "gpt-4o-mini-mock")
    created = completion.get("created", int(time.time()))
    choice0 = (completion.get("choices") or [{}])[0]
    message = choice0.get("message") or {}
    content = message.get("content")
    tool_calls = message.get("tool_calls") or []
    finish_reason = choice0.get("finish_reason") or ("tool_calls" if tool_calls else "stop")

    chunks: list[str] = []
    role_frame = {
        "id": comp_id,
        "object": "chat.completion.chunk",
        "created": created,
        "model": model,
        "choices": [{"index": 0, "delta": {"role": "assistant"}, "finish_reason": None}],
    }
    chunks.append(f"data: {json.dumps(role_frame, ensure_ascii=False)}\n\n")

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

    final_frame = {
        "id": comp_id,
        "object": "chat.completion.chunk",
        "created": created,
        "model": model,
        "choices": [{"index": 0, "delta": {}, "finish_reason": finish_reason}],
    }
    chunks.append(f"data: {json.dumps(final_frame, ensure_ascii=False)}\n\n")
    chunks.append("data: [DONE]\n\n")
    return chunks


def sse_chunks_to_chat_completion(chunks: list[str], *, default_model: str = "gpt-4o") -> dict[str, Any]:
    """Reassemble OpenAI Chat SSE chunks into a normalized Chat Completions JSON payload."""
    comp_id = f"chatcmpl-{uuid4().hex[:10]}"
    model = default_model
    created = int(time.time())
    content_parts: list[str] = []
    tool_builders: dict[int, dict[str, Any]] = {}
    finish_reason: str | None = None

    for raw in chunks:
        for line in raw.splitlines():
            line = line.strip()
            if not line.startswith("data:"):
                continue
            payload_str = line[5:].strip()
            if not payload_str or payload_str == "[DONE]":
                continue
            try:
                frame = json.loads(payload_str)
            except json.JSONDecodeError:
                continue
            comp_id = frame.get("id") or comp_id
            model = frame.get("model") or model
            created = frame.get("created") or created
            choices = frame.get("choices") or []
            if not choices:
                continue
            c0 = choices[0]
            delta = c0.get("delta") or {}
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
    if tool_calls:
        message["tool_calls"] = tool_calls

    return {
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


# ---------------------------------------------------------------------------
# OpenAI Responses API (/v1/responses) <-> Normalized Chat
# ---------------------------------------------------------------------------


def responses_to_normalized_chat(resp_payload: dict[str, Any]) -> dict[str, Any]:
    """Convert an OpenAI Responses API JSON payload into normalized Chat Completion structure."""
    text_parts: list[str] = []
    tool_calls: list[dict[str, Any]] = []

    for item in resp_payload.get("output") or []:
        if not isinstance(item, dict):
            continue
        item_type = item.get("type")
        if item_type == "message":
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
    if tool_calls:
        message["tool_calls"] = tool_calls

    return {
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
    }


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

    output: list[dict[str, Any]] = []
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

    base = dict(template or {})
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
    return base


def responses_to_sse_chunks(resp_payload: dict[str, Any], chunk_size: int = 24) -> list[str]:
    """Serialize an OpenAI Responses JSON payload into Responses SSE event frames."""
    resp_id = resp_payload.get("id") or f"resp_{uuid4().hex[:10]}"
    chunks: list[str] = [
        f"event: response.created\ndata: {json.dumps({'type': 'response.created', 'response': {'id': resp_id, 'status': 'in_progress', 'model': resp_payload.get('model')}}, ensure_ascii=False)}\n\n"
    ]
    for item in resp_payload.get("output") or []:
        if item.get("type") == "message":
            for blk in item.get("content") or []:
                text = blk.get("text") or ""
                for i in range(0, len(text), chunk_size):
                    piece = text[i : i + chunk_size]
                    evt = {"type": "response.output_text.delta", "delta": piece}
                    chunks.append(f"event: response.output_text.delta\ndata: {json.dumps(evt, ensure_ascii=False)}\n\n")
        elif item.get("type") == "function_call":
            args = item.get("arguments") or "{}"
            call_id = item.get("call_id") or f"call_{uuid4().hex[:8]}"
            add_evt = {"type": "response.output_item.added", "item": item}
            chunks.append(f"event: response.output_item.added\ndata: {json.dumps(add_evt, ensure_ascii=False)}\n\n")
            for i in range(0, len(args), chunk_size):
                piece = args[i : i + chunk_size]
                delta_evt = {"type": "response.function_call_arguments.delta", "call_id": call_id, "delta": piece}
                chunks.append(
                    f"event: response.function_call_arguments.delta\ndata: {json.dumps(delta_evt, ensure_ascii=False)}\n\n"
                )
    done_evt = {"type": "response.completed", "response": resp_payload}
    chunks.append(f"event: response.completed\ndata: {json.dumps(done_evt, ensure_ascii=False)}\n\n")
    return chunks


def responses_sse_to_normalized_chat(chunks: list[str], *, default_model: str = "gpt-4o") -> dict[str, Any]:
    """Reassemble OpenAI Responses SSE frames (text & streamed function_calls) into normalized Chat JSON."""
    text_parts: list[str] = []
    completed_resp: dict[str, Any] | None = None
    fn_calls: dict[str, dict[str, Any]] = {}
    fn_order: list[str] = []

    for raw in chunks:
        for line in raw.splitlines():
            line = line.strip()
            if not line.startswith("data:"):
                continue
            try:
                evt = json.loads(line[5:].strip())
            except json.JSONDecodeError:
                continue
            etype = evt.get("type")
            if etype == "response.output_text.delta" and isinstance(evt.get("delta"), str):
                text_parts.append(evt["delta"])
            elif etype == "response.output_item.added":
                item = evt.get("item") or {}
                if item.get("type") == "function_call":
                    cid = str(item.get("call_id") or item.get("id") or f"call_{len(fn_order)}")
                    if cid not in fn_calls:
                        fn_order.append(cid)
                        fn_calls[cid] = {
                            "id": cid,
                            "type": "function",
                            "function": {
                                "name": str(item.get("name") or ""),
                                "arguments": str(item.get("arguments") or ""),
                            },
                        }
            elif etype == "response.function_call_arguments.delta":
                cid = str(evt.get("call_id") or evt.get("item_id") or (fn_order[-1] if fn_order else "call_0"))
                if cid not in fn_calls:
                    fn_order.append(cid)
                    fn_calls[cid] = {"id": cid, "type": "function", "function": {"name": "", "arguments": ""}}
                if isinstance(evt.get("delta"), str):
                    fn_calls[cid]["function"]["arguments"] += evt["delta"]
            elif etype == "response.completed" and isinstance(evt.get("response"), dict):
                completed_resp = evt["response"]

    if completed_resp is not None:
        return responses_to_normalized_chat(completed_resp)

    tool_calls = [fn_calls[cid] for cid in fn_order]
    message: dict[str, Any] = {
        "role": "assistant",
        "content": "".join(text_parts) if text_parts else (None if tool_calls else ""),
    }
    if tool_calls:
        message["tool_calls"] = tool_calls
    return {
        "id": f"resp_{uuid4().hex[:10]}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": default_model,
        "choices": [
            {
                "index": 0,
                "message": message,
                "finish_reason": "tool_calls" if tool_calls else "stop",
            }
        ],
    }


# ---------------------------------------------------------------------------
# Anthropic Messages API (/v1/messages) <-> Normalized Chat
# ---------------------------------------------------------------------------


def anthropic_to_normalized_chat(anth_payload: dict[str, Any]) -> dict[str, Any]:
    """Convert an Anthropic Messages JSON payload into normalized Chat Completion structure."""
    text_parts: list[str] = []
    tool_calls: list[dict[str, Any]] = []

    for blk in anth_payload.get("content") or []:
        if not isinstance(blk, dict):
            continue
        btype = blk.get("type")
        if btype == "text" and isinstance(blk.get("text"), str):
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
    if tool_calls:
        message["tool_calls"] = tool_calls

    return {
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
    }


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

    blocks: list[dict[str, Any]] = []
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

    base = dict(template or {})
    base.update(
        {
            "id": base.get("id") or f"msg_{uuid4().hex[:10]}",
            "type": "message",
            "role": "assistant",
            "model": chat_payload.get("model") or base.get("model") or "claude-3-7-sonnet",
            "content": blocks,
            "stop_reason": "tool_use" if tool_calls else "end_turn",
            "stop_sequence": None,
            "usage": base.get("usage") or {"input_tokens": 96, "output_tokens": 64},
        }
    )
    return base


def anthropic_to_sse_chunks(anth_payload: dict[str, Any], chunk_size: int = 24) -> list[str]:
    """Serialize an Anthropic Messages JSON payload into Anthropic SSE event frames."""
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
            "usage": {"input_tokens": 96, "output_tokens": 1},
        },
    }
    chunks = [f"event: message_start\ndata: {json.dumps(msg_start, ensure_ascii=False)}\n\n"]

    for idx, blk in enumerate(anth_payload.get("content") or []):
        btype = blk.get("type")
        if btype == "text":
            text = blk.get("text") or ""
            start_evt = {"type": "content_block_start", "index": idx, "content_block": {"type": "text", "text": ""}}
            chunks.append(f"event: content_block_start\ndata: {json.dumps(start_evt, ensure_ascii=False)}\n\n")
            for i in range(0, len(text), chunk_size):
                delta_evt = {
                    "type": "content_block_delta",
                    "index": idx,
                    "delta": {"type": "text_delta", "text": text[i : i + chunk_size]},
                }
                chunks.append(f"event: content_block_delta\ndata: {json.dumps(delta_evt, ensure_ascii=False)}\n\n")
            chunks.append(
                f"event: content_block_stop\ndata: {json.dumps({'type': 'content_block_stop', 'index': idx})}\n\n"
            )
        elif btype == "tool_use":
            start_evt = {
                "type": "content_block_start",
                "index": idx,
                "content_block": {"type": "tool_use", "id": blk.get("id"), "name": blk.get("name"), "input": {}},
            }
            chunks.append(f"event: content_block_start\ndata: {json.dumps(start_evt, ensure_ascii=False)}\n\n")
            raw_json = json.dumps(blk.get("input") or {}, ensure_ascii=False)
            for i in range(0, len(raw_json), chunk_size):
                delta_evt = {
                    "type": "content_block_delta",
                    "index": idx,
                    "delta": {"type": "input_json_delta", "partial_json": raw_json[i : i + chunk_size]},
                }
                chunks.append(f"event: content_block_delta\ndata: {json.dumps(delta_evt, ensure_ascii=False)}\n\n")
            chunks.append(
                f"event: content_block_stop\ndata: {json.dumps({'type': 'content_block_stop', 'index': idx})}\n\n"
            )

    msg_delta = {
        "type": "message_delta",
        "delta": {"stop_reason": anth_payload.get("stop_reason", "end_turn"), "stop_sequence": None},
        "usage": {"output_tokens": 64},
    }
    chunks.append(f"event: message_delta\ndata: {json.dumps(msg_delta, ensure_ascii=False)}\n\n")
    chunks.append(f"event: message_stop\ndata: {json.dumps({'type': 'message_stop'})}\n\n")
    return chunks


def anthropic_sse_to_normalized_chat(chunks: list[str], *, default_model: str = "claude-3-7-sonnet") -> dict[str, Any]:
    """Reassemble Anthropic SSE event frames into a normalized Chat Completion payload."""
    msg_id = f"msg_{uuid4().hex[:10]}"
    model = default_model
    blocks: dict[int, dict[str, Any]] = {}

    for raw in chunks:
        for line in raw.splitlines():
            line = line.strip()
            if not line.startswith("data:"):
                continue
            try:
                evt = json.loads(line[5:].strip())
            except json.JSONDecodeError:
                continue
            etype = evt.get("type")
            if etype == "message_start":
                msg = evt.get("message") or {}
                msg_id = msg.get("id") or msg_id
                model = msg.get("model") or model
            elif etype == "content_block_start":
                idx = int(evt.get("index", 0))
                blk = dict(evt.get("content_block") or {})
                if blk.get("type") == "tool_use":
                    blk["_json_buf"] = ""
                blocks[idx] = blk
            elif etype == "content_block_delta":
                idx = int(evt.get("index", 0))
                blk = blocks.setdefault(idx, {"type": "text", "text": ""})
                delta = evt.get("delta") or {}
                if delta.get("type") == "text_delta" and isinstance(delta.get("text"), str):
                    blk["text"] = str(blk.get("text", "")) + delta["text"]
                elif delta.get("type") == "input_json_delta" and isinstance(delta.get("partial_json"), str):
                    blk["_json_buf"] = str(blk.get("_json_buf", "")) + delta["partial_json"]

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
        final_blocks.append(blk)

    return anthropic_to_normalized_chat({"id": msg_id, "model": model, "content": final_blocks})
