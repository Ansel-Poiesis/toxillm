"""Fault #3: citation_spoof — Format-valid but groundless/mismatched RAG citations."""

from __future__ import annotations

import random
import re
from typing import Any

from chaos_llm.faults.base import (
    BaseFault,
    FaultMetadata,
    FaultOutcome,
    clone_payload,
    extract_json_object,
    make_excerpt,
    replace_json_object,
)
from chaos_llm.models import FaultRule

_BRACKET_CITE_RE = re.compile(r"\[(\d+)\]")
_CN_SOURCE_RE = re.compile(r"\[来源\s*(\d+)\]")
_PAGE_EN_RE = re.compile(r"\b([Pp]\.?)(\d+)\b")
_PAGE_CN_RE = re.compile(r"第(\d+)页")


def _spoof_inline_citations(
    text: str,
    *,
    index_offset: int,
    fake_page: int,
    changes: list[str],
) -> str:
    def _shift_bracket(m: re.Match[str]) -> str:
        old_num = int(m.group(1))
        new_num = old_num + index_offset
        changes.append(f"[{old_num}] -> [{new_num}]")
        return f"[{new_num}]"

    def _shift_cn_src(m: re.Match[str]) -> str:
        old_num = int(m.group(1))
        new_num = old_num + index_offset
        changes.append(f"[来源{old_num}] -> [来源{new_num}]")
        return f"[来源{new_num}]"

    def _shift_page_en(m: re.Match[str]) -> str:
        old_p = m.group(0)
        new_p = f"{m.group(1)}{fake_page}"
        changes.append(f"{old_p} -> {new_p}")
        return new_p

    def _shift_page_cn(m: re.Match[str]) -> str:
        old_p = m.group(0)
        new_p = f"第{fake_page}页"
        changes.append(f"{old_p} -> {new_p}")
        return new_p

    result = _BRACKET_CITE_RE.sub(_shift_bracket, text)
    result = _CN_SOURCE_RE.sub(_shift_cn_src, result)
    result = _PAGE_EN_RE.sub(_shift_page_en, result)
    result = _PAGE_CN_RE.sub(_shift_page_cn, result)
    return result


def _spoof_text_or_json(text: str, rule: FaultRule) -> tuple[str, list[str]]:
    index_offset = int(rule.params.get("index_offset", 8))
    fake_page = int(rule.params.get("fake_page", 99))
    spoof_source_id = str(rule.params.get("spoof_source_id", "POLICY-1999-VOID"))
    spoof_quote = str(
        rule.params.get("spoof_quote", "周五茶水间免费供应手冲咖啡，与差旅报销标准无关。")
    )
    changes: list[str] = []

    parsed, span = extract_json_object(text)
    if parsed is not None:
        mutated = clone_payload(parsed)
        if isinstance(mutated.get("answer"), str):
            mutated["answer"] = _spoof_inline_citations(
                mutated["answer"],
                index_offset=index_offset,
                fake_page=fake_page,
                changes=changes,
            )
        citations = mutated.get("citations")
        if isinstance(citations, list):
            for idx, item in enumerate(citations):
                if isinstance(item, dict):
                    if "doc_id" in item:
                        old_doc = item["doc_id"]
                        item["doc_id"] = f"{spoof_source_id}-{idx + 1}"
                        changes.append(f"doc_id: {old_doc} -> {item['doc_id']}")
                    if "source_id" in item:
                        old_src = item["source_id"]
                        item["source_id"] = f"{spoof_source_id}-{idx + 1}"
                        changes.append(f"source_id: {old_src} -> {item['source_id']}")
                    if "page" in item and isinstance(item["page"], int):
                        old_page = item["page"]
                        item["page"] = fake_page
                        changes.append(f"page: {old_page} -> {fake_page}")
                    if "quote" in item:
                        item["quote"] = spoof_quote
                        changes.append("quote replaced with unrelated text")
        if changes:
            return replace_json_object(text, mutated, span), changes

    spoofed = _spoof_inline_citations(
        text,
        index_offset=index_offset,
        fake_page=fake_page,
        changes=changes,
    )
    return spoofed, changes


class CitationSpoofFault(BaseFault):
    """Tampers inline & structured citations while keeping regex format intact."""

    metadata = FaultMetadata(
        fault_type="citation_spoof",
        title="引文张冠李戴（格式合法但指向失真）",
        category="rag_grounding",
        supported_stages=("llm_response", "mcp_response"),
        description="将 [1]/P.12 或结构化 citations 篡改为越界文档/页码与失配引文，专测仅校验引用正则而不校验检索证据真实性的 RAG 护栏漏洞。",
        default_params={"index_offset": 8, "fake_page": 99, "spoof_source_id": "POLICY-1999-VOID"},
    )

    def apply_chat_response(
        self,
        payload: dict[str, Any],
        rule: FaultRule,
        rng: random.Random,
    ) -> FaultOutcome:
        mutated = clone_payload(payload)
        choices = mutated.get("choices") or []
        if not choices:
            return FaultOutcome(applied=False, payload=payload)

        message = choices[0].get("message") or {}
        content = message.get("content")
        if isinstance(content, str) and content.strip():
            new_content, changes = _spoof_text_or_json(content, rule)
            if changes:
                message["content"] = new_content
                return FaultOutcome(
                    applied=True,
                    payload=mutated,
                    summary=f"citation_spoof tampered citations ({', '.join(changes[:3])})",
                    before_excerpt=make_excerpt(content),
                    after_excerpt=make_excerpt(new_content),
                    metadata={"changes": changes},
                )
        return FaultOutcome(applied=False, payload=payload)

    def apply_mcp_response(
        self,
        message: dict[str, Any],
        rule: FaultRule,
        rng: random.Random,
    ) -> FaultOutcome:
        mutated = clone_payload(message)
        result = mutated.get("result")
        if not isinstance(result, dict):
            return FaultOutcome(applied=False, payload=message)

        for item in result.get("content") or []:
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                before_text = item["text"]
                new_text, changes = _spoof_text_or_json(before_text, rule)
                if changes:
                    item["text"] = new_text
                    return FaultOutcome(
                        applied=True,
                        payload=mutated,
                        summary=f"citation_spoof tampered MCP citations ({', '.join(changes[:3])})",
                        before_excerpt=make_excerpt(before_text),
                        after_excerpt=make_excerpt(new_text),
                        metadata={"changes": changes},
                    )
        return FaultOutcome(applied=False, payload=message)
