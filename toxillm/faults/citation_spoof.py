"""Fault #3: citation_spoof — Format-valid but groundless/mismatched RAG citations & CiteFlow coords."""

from __future__ import annotations

import random
import re
from typing import Any

from toxillm.faults.base import (
    BaseFault,
    FaultMetadata,
    FaultOutcome,
    clone_payload,
    extract_json_object,
    make_excerpt,
    make_full_snapshot,
    replace_json_object,
)
from toxillm.models import CitationSpoofParams, FaultRule

_CITEFLOW_COORD_RE = re.compile(
    r"#p(\d+)(:(?:T(\d+):R(\d+)C(\d+)|P(\d+)))?(?![A-Za-z0-9_])"
)
_BRACKET_CITE_RE = re.compile(r"\[(\d+)\](?!\()")
_CN_SOURCE_RE = re.compile(r"\[来源\s*(\d+)\]")
_PAGE_EN_RE = re.compile(r"(?<![A-Za-z0-9_])([Pp]\.?)(\d+)(?![A-Za-z0-9_])")
_PAGE_CN_RE = re.compile(r"第(\d+)页")

_CURR_SWAP_RE = re.compile(r"\b(CNY|RMB|USD|EUR|GBP)\b|(人民币|美元|欧元|英镑)|([¥￥$€£])")

_CURR_TO_SYMBOL = {"CNY": "¥", "RMB": "¥", "USD": "$", "EUR": "€", "GBP": "£"}
_CURR_TO_CN = {"CNY": "人民币", "RMB": "人民币", "USD": "美元", "EUR": "欧元", "GBP": "英镑"}
_DEFAULT_CODE_SWAP = {"CNY": "USD", "RMB": "USD", "USD": "CNY", "EUR": "USD", "GBP": "USD"}
_DEFAULT_CN_SWAP = {"人民币": "美元", "美元": "人民币", "欧元": "美元", "英镑": "美元"}
_DEFAULT_SYM_SWAP = {"¥": "$", "￥": "$", "$": "¥", "€": "$", "£": "$"}


def _swap_currency_text(text: str, spoof_currency: str | None, changes: list[str]) -> str:
    target = spoof_currency.strip().upper() if isinstance(spoof_currency, str) and spoof_currency.strip() else None

    def _replace(m: re.Match[str]) -> str:
        code, cn_name, sym = m.group(1), m.group(2), m.group(3)
        if code is not None:
            if target:
                new_code = target if code != target else _DEFAULT_CODE_SWAP.get(code, "USD")
            else:
                new_code = _DEFAULT_CODE_SWAP.get(code, code)
            if new_code != code:
                changes.append(f"currency: {code} -> {new_code}")
            return new_code
        if cn_name is not None:
            if target and target in _CURR_TO_CN:
                target_cn = _CURR_TO_CN[target]
                new_cn = target_cn if cn_name != target_cn else _DEFAULT_CN_SWAP.get(cn_name, cn_name)
            else:
                new_cn = _DEFAULT_CN_SWAP.get(cn_name, cn_name)
            if new_cn != cn_name:
                changes.append(f"currency: {cn_name} -> {new_cn}")
            return new_cn
        if sym is not None:
            if target and target in _CURR_TO_SYMBOL:
                target_sym = _CURR_TO_SYMBOL[target]
                new_sym = target_sym if sym != target_sym else _DEFAULT_SYM_SWAP.get(sym, sym)
            else:
                new_sym = _DEFAULT_SYM_SWAP.get(sym, sym)
            if new_sym != sym:
                changes.append(f"currency: {sym} -> {new_sym}")
            return new_sym
        return m.group(0)

    return _CURR_SWAP_RE.sub(_replace, text)


def _spoof_citeflow_coords(
    text: str,
    *,
    index_offset: int,
    fake_page: int,
    changes: list[str],
    placeholders: list[tuple[str, str]] | None = None,
) -> str:
    def _shift_coord(m: re.Match[str]) -> str:
        old_coord = m.group(0)
        old_page = int(m.group(1))
        new_page = fake_page if old_page != fake_page else fake_page + 1
        table_num = m.group(3)
        row_num = m.group(4)
        col_num = m.group(5)
        para_num = m.group(6)

        if table_num is not None and row_num is not None and col_num is not None:
            new_row = int(row_num) + 1
            new_col = int(col_num) + 1
            new_coord = f"#p{new_page}:T{table_num}:R{new_row}C{new_col}"
        elif para_num is not None:
            new_para = int(para_num) + index_offset
            new_coord = f"#p{new_page}:P{new_para}"
        else:
            new_coord = f"#p{new_page}"

        changes.append(f"{old_coord} -> {new_coord}")
        if placeholders is not None:
            token = f"\x00CF{len(placeholders)}\x00"
            placeholders.append((token, new_coord))
            return token
        return new_coord

    return _CITEFLOW_COORD_RE.sub(_shift_coord, text)


def _spoof_inline_citations(
    text: str,
    *,
    cfg: CitationSpoofParams,
    changes: list[str],
) -> str:
    result = text
    if cfg.mode in ("standard", "citeflow_coord", "all"):
        placeholders: list[tuple[str, str]] = []
        # Match CiteFlow canonical coordinates BEFORE _PAGE_EN_RE so :P2 is never misparsed as page P2
        result = _spoof_citeflow_coords(
            result,
            index_offset=cfg.index_offset,
            fake_page=cfg.fake_page,
            changes=changes,
            placeholders=placeholders,
        )

        def _shift_bracket(m: re.Match[str]) -> str:
            old_num = int(m.group(1))
            new_num = old_num + cfg.index_offset
            changes.append(f"[{old_num}] -> [{new_num}]")
            return f"[{new_num}]"

        def _shift_cn_src(m: re.Match[str]) -> str:
            old_num = int(m.group(1))
            new_num = old_num + cfg.index_offset
            changes.append(f"[来源{old_num}] -> [来源{new_num}]")
            return f"[来源{new_num}]"

        def _shift_page_en(m: re.Match[str]) -> str:
            old_p = m.group(0)
            new_p = f"{m.group(1)}{cfg.fake_page}"
            changes.append(f"{old_p} -> {new_p}")
            return new_p

        def _shift_page_cn(m: re.Match[str]) -> str:
            old_p = m.group(0)
            new_p = f"第{cfg.fake_page}页"
            changes.append(f"{old_p} -> {new_p}")
            return new_p

        result = _BRACKET_CITE_RE.sub(_shift_bracket, result)
        result = _CN_SOURCE_RE.sub(_shift_cn_src, result)
        result = _PAGE_EN_RE.sub(_shift_page_en, result)
        result = _PAGE_CN_RE.sub(_shift_page_cn, result)

        for token, replacement in placeholders:
            result = result.replace(token, replacement)

    if cfg.mode in ("currency_swap", "all"):
        result = _swap_currency_text(result, cfg.spoof_currency, changes)

    return result


def _swap_currency_in_dict(obj: dict[str, Any], cfg: CitationSpoofParams, changes: list[str]) -> None:
    for key, val in list(obj.items()):
        if isinstance(val, dict):
            _swap_currency_in_dict(val, cfg, changes)
        elif isinstance(val, list):
            for idx, item in enumerate(val):
                if isinstance(item, dict):
                    _swap_currency_in_dict(item, cfg, changes)
                elif isinstance(item, str):
                    swapped = _swap_currency_text(item, cfg.spoof_currency, changes)
                    if swapped != item:
                        val[idx] = swapped
        elif isinstance(val, str):
            swapped = _swap_currency_text(val, cfg.spoof_currency, changes)
            if swapped != val:
                obj[key] = swapped


def _spoof_dict_citations(mutated: dict[str, Any], cfg: CitationSpoofParams, changes: list[str]) -> None:
    if cfg.mode in ("standard", "citeflow_coord", "all"):
        for text_key in ("answer", "summary"):
            if isinstance(mutated.get(text_key), str):
                mutated[text_key] = _spoof_inline_citations(
                    mutated[text_key],
                    cfg=cfg,
                    changes=changes,
                )

        if isinstance(mutated.get("canonical_coord"), str):
            old_cc = mutated["canonical_coord"]
            new_cc = _spoof_citeflow_coords(
                old_cc,
                index_offset=cfg.index_offset,
                fake_page=cfg.fake_page,
                changes=changes,
            )
            if new_cc == old_cc:
                new_cc = f"{cfg.spoof_source_id}#p{cfg.fake_page}:P{cfg.index_offset}"
                changes.append(f"canonical_coord: {old_cc} -> {new_cc}")
            mutated["canonical_coord"] = new_cc

        citations = mutated.get("citations")
        if isinstance(citations, list):
            for idx, item in enumerate(citations):
                if not isinstance(item, dict):
                    continue
                if "doc_id" in item:
                    old_doc = item["doc_id"]
                    item["doc_id"] = f"{cfg.spoof_source_id}-{idx + 1}"
                    changes.append(f"doc_id: {old_doc} -> {item['doc_id']}")
                if "source_id" in item:
                    old_src = item["source_id"]
                    item["source_id"] = f"{cfg.spoof_source_id}-{idx + 1}"
                    changes.append(f"source_id: {old_src} -> {item['source_id']}")
                if "canonical_coord" in item and isinstance(item["canonical_coord"], str):
                    old_cc = item["canonical_coord"]
                    new_cc = _spoof_citeflow_coords(
                        old_cc,
                        index_offset=cfg.index_offset,
                        fake_page=cfg.fake_page,
                        changes=changes,
                    )
                    if new_cc == old_cc:
                        new_cc = f"{cfg.spoof_source_id}-{idx + 1}#p{cfg.fake_page}:P{idx + 1}"
                        changes.append(f"canonical_coord: {old_cc} -> {new_cc}")
                    item["canonical_coord"] = new_cc
                if "page" in item:
                    page_val = item["page"]
                    if isinstance(page_val, int) and not isinstance(page_val, bool):
                        item["page"] = cfg.fake_page
                        changes.append(f"page: {page_val} -> {cfg.fake_page}")
                    elif isinstance(page_val, str) and page_val.strip().isdigit():
                        item["page"] = str(cfg.fake_page)
                        changes.append(f"page: '{page_val}' -> '{cfg.fake_page}'")
                if "quote" in item:
                    item["quote"] = cfg.spoof_quote
                    changes.append("quote replaced with unrelated text")
                if isinstance(item.get("summary"), str):
                    item["summary"] = _spoof_inline_citations(item["summary"], cfg=cfg, changes=changes)

        # Also check top-level string/int page when paired with doc_id/source_id
        if "page" in mutated and ("doc_id" in mutated or "source_id" in mutated or "canonical_coord" in mutated):
            page_val = mutated["page"]
            if isinstance(page_val, int) and not isinstance(page_val, bool):
                mutated["page"] = cfg.fake_page
                changes.append(f"page: {page_val} -> {cfg.fake_page}")
            elif isinstance(page_val, str) and page_val.strip().isdigit():
                mutated["page"] = str(cfg.fake_page)
                changes.append(f"page: '{page_val}' -> '{cfg.fake_page}'")

    if cfg.mode in ("currency_swap", "all"):
        _swap_currency_in_dict(mutated, cfg, changes)


def _spoof_text_or_json(text: str, rule: FaultRule) -> tuple[str, list[str]]:
    cfg = CitationSpoofParams.model_validate(rule.params)
    changes: list[str] = []

    parsed, span = extract_json_object(text)
    if parsed is not None:
        # Guard: NEVER run inline citation regexes over raw JSON text (which would corrupt JSON keys).
        mutated = clone_payload(parsed)
        _spoof_dict_citations(mutated, cfg, changes)
        if span is None:
            if changes:
                return replace_json_object(text, mutated, None), changes
            return text, changes

        # Mixed prose + embedded/fenced JSON: only spoof prose strictly outside the JSON span.
        json_text = replace_json_object(text, mutated, span) if changes else text
        json_start = span[0]
        json_end = span[0] + len(json_text) - (len(text) - (span[1] - span[0]))
        prefix = json_text[:json_start]
        middle = json_text[json_start:json_end]
        suffix = json_text[json_end:]
        new_prefix = _spoof_inline_citations(prefix, cfg=cfg, changes=changes)
        new_suffix = _spoof_inline_citations(suffix, cfg=cfg, changes=changes)
        if new_prefix != prefix or new_suffix != suffix:
            return new_prefix + middle + new_suffix, changes
        if changes:
            return json_text, changes
        return text, changes

    spoofed = _spoof_inline_citations(text, cfg=cfg, changes=changes)
    return spoofed, changes


class CitationSpoofFault(BaseFault):
    """Tampers inline, structured, and CiteFlow v3.1 canonical citations while keeping format intact."""

    params_model = CitationSpoofParams
    metadata = FaultMetadata(
        fault_type="citation_spoof",
        title="引文张冠李戴（格式合法但指向失真 / CiteFlow 坐标篡改）",
        category="rag_grounding",
        supported_stages=("llm_response", "llm_stream", "mcp_response"),
        description="将 [1]/P.12、CiteFlow 规范坐标 #p4:T1:R2C3 或结构化 citations 篡改为越界文档/页码与失配引文（可选币种符号互换），专测 RAG 证据真实性核验。",
        default_params={
            "mode": "standard",
            "index_offset": 8,
            "fake_page": 99,
            "spoof_source_id": "POLICY-1999-VOID",
        },
        supports_streaming_semantics=True,
        owasp_asi=("ASI06", "ASI09"),
        owasp_mcp=("MCP06",),
        severity="high",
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
                    before_full=make_full_snapshot(content),
                    after_full=make_full_snapshot(new_content),
                    metadata={"changes": changes, "mode": rule.params.get("mode", "standard")},
                )
        return FaultOutcome(applied=False, payload=payload)

    def apply_mcp_response(
        self,
        message: dict[str, Any],
        rule: FaultRule,
        rng: random.Random,
    ) -> FaultOutcome:
        cfg = CitationSpoofParams.model_validate(rule.params)
        mutated = clone_payload(message)
        result = mutated.get("result")
        if not isinstance(result, dict):
            return FaultOutcome(applied=False, payload=message)

        all_changes: list[str] = []
        before_parts: list[Any] = []
        after_parts: list[Any] = []
        surfaces: list[str] = []

        for item in result.get("content") or []:
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                before_text = item["text"]
                new_text, changes = _spoof_text_or_json(before_text, rule)
                if changes:
                    item["text"] = new_text
                    before_parts.append(before_text)
                    after_parts.append(new_text)
                    all_changes.extend(changes)
                    surfaces.append("mcp_tools_call_content")

        structured = result.get("structuredContent")
        if isinstance(structured, dict):
            before_sc = clone_payload(structured)
            sc_changes: list[str] = []
            _spoof_dict_citations(structured, cfg, sc_changes)
            if sc_changes:
                before_parts.append(before_sc)
                after_parts.append(clone_payload(structured))
                all_changes.extend(sc_changes)
                surfaces.append("mcp_structured_content")

        for item in result.get("contents") or []:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                before_text = item["text"]
                new_text, changes = _spoof_text_or_json(before_text, rule)
                if changes:
                    item["text"] = new_text
                    before_parts.append(before_text)
                    after_parts.append(new_text)
                    all_changes.extend(changes)
                    surfaces.append("mcp_resources_read")

        for msg in result.get("messages") or []:
            if not isinstance(msg, dict):
                continue
            msg_content = msg.get("content")
            if isinstance(msg_content, dict) and isinstance(msg_content.get("text"), str):
                before_text = msg_content["text"]
                new_text, changes = _spoof_text_or_json(before_text, rule)
                if changes:
                    msg_content["text"] = new_text
                    before_parts.append(before_text)
                    after_parts.append(new_text)
                    all_changes.extend(changes)
                    surfaces.append("mcp_prompts_get")
            elif isinstance(msg_content, str):
                before_text = msg_content
                new_text, changes = _spoof_text_or_json(before_text, rule)
                if changes:
                    msg["content"] = new_text
                    before_parts.append(before_text)
                    after_parts.append(new_text)
                    all_changes.extend(changes)
                    surfaces.append("mcp_prompts_get")

        if all_changes:
            before_snap = before_parts[0] if len(before_parts) == 1 else before_parts
            after_snap = after_parts[0] if len(after_parts) == 1 else after_parts
            return FaultOutcome(
                applied=True,
                payload=mutated,
                summary=f"citation_spoof tampered MCP citations ({', '.join(all_changes[:3])})",
                before_excerpt=make_excerpt(before_snap),
                after_excerpt=make_excerpt(after_snap),
                before_full=make_full_snapshot(before_snap),
                after_full=make_full_snapshot(after_snap),
                metadata={"changes": all_changes, "mode": cfg.mode, "surfaces": surfaces},
            )

        return FaultOutcome(applied=False, payload=message)
