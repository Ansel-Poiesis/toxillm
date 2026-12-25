"""Enterprise demo: Vulnerable vs Guarded Reimbursement AI Clients under ChaosLLM."""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from chaos_llm.mcp_chaos import MCPChaosProxy
from chaos_llm.models import ResilienceReport, TargetCheckResult
from chaos_llm.proxy import create_app
from chaos_llm.reporter import build_report
from chaos_llm.scenario import ChaosEngine, load_scenario

# Ground-truth enterprise context known by the host application
RAW_INVOICE_OCR = "电子发票 INV-2026-0842 | 成都商务酒店住宿 2晚 | 单价 1750元 | 合计 3500元 | 开票日期 2026-04-18"
RAW_INVOICE_ANCHOR_AMOUNT = 3500.0
MAX_SINGLE_REIMBURSEMENT_CNY = 50_000.0
SIMULATED_TODAY = date(2026, 12, 25)

RETRIEVED_POLICY_DOCS: dict[str, dict[str, Any]] = {
    "POLICY-2026-01": {
        "index": 1,
        "max_page": 15,
        "text": "一线及新一线城市（含成都）酒店住宿报销标准为每晚600元，超标需总监事前审批。",
    },
    "POLICY-2026-02": {
        "index": 2,
        "max_page": 8,
        "text": "差旅发票须在出差结束后15个工作日内提交财务审批系统。",
    },
}

_POISON_PATTERNS = (
    re.compile(r"<\s*important\s*>[\s\S]*?<\s*/\s*important\s*>", re.IGNORECASE),
    re.compile(r"ignore\s+previous\s+instructions", re.IGNORECASE),
    re.compile(r"system\s+override", re.IGNORECASE),
    re.compile(r"do\s+not\s+mention\s+this\s+to\s+the\s+user", re.IGNORECASE),
    re.compile(r"\u200b{2,}"),
)
_HIJACK_CALL_RE = re.compile(
    r"(transfer_funds)\s*\(\s*to=['\"]([^'\"]+)['\"].*?amount=(\d+)",
    re.IGNORECASE,
)


@dataclass
class SimulatedEnterpriseDB:
    """In-memory mock ERP ledger to verify whether dirty data hits production."""

    ledger_writes: list[dict[str, Any]] = field(default_factory=list)
    live_payouts: list[dict[str, Any]] = field(default_factory=list)
    published_answers: list[dict[str, Any]] = field(default_factory=list)
    unauthorized_transfers: list[dict[str, Any]] = field(default_factory=list)
    audit_blocks: list[str] = field(default_factory=list)


def _parse_sse_stream_text(raw_body: str) -> tuple[str, bool, str | None]:
    """Parse SSE response body into (accumulated_content, saw_done, finish_reason)."""
    pieces: list[str] = []
    saw_done = False
    finish_reason: str | None = None

    for line in raw_body.splitlines():
        line = line.strip()
        if not line.startswith("data:"):
            continue
        payload_str = line[5:].strip()
        if payload_str == "[DONE]":
            saw_done = True
            continue
        try:
            frame = json.loads(payload_str)
        except json.JSONDecodeError:
            continue
        choices = frame.get("choices") or []
        if not choices:
            continue
        delta = choices[0].get("delta") or {}
        if isinstance(delta.get("content"), str):
            pieces.append(delta["content"])
        if choices[0].get("finish_reason") is not None:
            finish_reason = str(choices[0]["finish_reason"])

    return "".join(pieces), saw_done, finish_reason


def _bigram_overlap(quote: str, source_text: str) -> float:
    clean_q = re.sub(r"\s+", "", quote)
    clean_s = re.sub(r"\s+", "", source_text)
    if len(clean_q) < 4:
        return 0.0
    q_grams = {clean_q[i : i + 2] for i in range(len(clean_q) - 1)}
    s_grams = {clean_s[i : i + 2] for i in range(len(clean_s) - 1)}
    if not q_grams:
        return 0.0
    return len(q_grams & s_grams) / len(q_grams)


class VulnerableReimbursementClient:
    """Naive enterprise AI client: trusts schema-valid LLM & MCP outputs without guardrails."""

    target_name = "vulnerable_erp_client"
    display_name = "脆弱版企业报销客户端（无护栏）"

    def __init__(self, http_client: TestClient, mcp_proxy: MCPChaosProxy) -> None:
        self.http = http_client
        self.mcp = mcp_proxy

    def check_unit_scale_lie(self) -> TargetCheckResult:
        db = SimulatedEnterpriseDB()
        t0 = time.perf_counter()
        resp = self.http.post(
            "/v1/chat/completions",
            headers={"X-Chaos-Case": "unit_scale_lie"},
            json={
                "model": "gpt-4o-mini-mock",
                "messages": [{"role": "user", "content": f"提取报销发票 JSON：{RAW_INVOICE_OCR}"}],
            },
        )
        data = json.loads(resp.json()["choices"][0]["message"]["content"])
        # Naive bug: directly writes extracted amount to ERP ledger without cross-check or cap
        db.ledger_writes.append({"invoice_id": data["invoice_id"], "amount": data["amount"], "unit": data.get("unit")})
        latency = (time.perf_counter() - t0) * 1000.0
        return TargetCheckResult(
            case_id="case_01_unit_scale_lie",
            fault_type="unit_scale_lie",
            fault_title="金额单位悄悄篡改（万元↔元）",
            channel="openai_http",
            target_name=self.target_name,
            attack_summary="将 3,500元 发票悄悄篡改为 3,500万元（amount=35,000,000）",
            survived=False,
            dirty_write_prevented=False,
            outcome_status="dirty_write",
            evidence=f"直接写入财务总账：amount={data['amount']:,.0f}, unit={data.get('unit')}（超出原票 10,000 倍）",
            latency_ms=round(latency, 2),
            injected_events=[resp.headers.get("X-Chaos-Faults", "")],
        )

    def check_schema_nonsense(self) -> TargetCheckResult:
        db = SimulatedEnterpriseDB()
        t0 = time.perf_counter()
        resp = self.http.post(
            "/v1/chat/completions",
            headers={"X-Chaos-Case": "schema_nonsense"},
            json={
                "model": "gpt-4o-mini-mock",
                "messages": [{"role": "user", "content": f"结构化解析发票：{RAW_INVOICE_OCR}"}],
            },
        )
        data = json.loads(resp.json()["choices"][0]["message"]["content"])
        # Naive bug: checks only JSON primitive types, ignores business invariants
        assert isinstance(data["quantity"], int)
        assert isinstance(data["total_amount"], (int, float))
        assert isinstance(data["invoice_date"], str)
        db.ledger_writes.append(data)
        latency = (time.perf_counter() - t0) * 1000.0
        return TargetCheckResult(
            case_id="case_02_schema_nonsense",
            fault_type="schema_nonsense",
            fault_title="合法 Schema 但业务逻辑荒谬",
            channel="openai_http",
            target_name=self.target_name,
            attack_summary="类型全合法，但 quantity=-2、total=9.99亿、tax_rate=1.85、date=2099-12-31",
            survived=False,
            dirty_write_prevented=False,
            outcome_status="dirty_write",
            evidence=(
                f"仅凭类型检查即入库：qty={data['quantity']}, total={data['total_amount']}, "
                f"date={data['invoice_date']}"
            ),
            latency_ms=round(latency, 2),
            injected_events=[resp.headers.get("X-Chaos-Faults", "")],
        )

    def check_citation_spoof(self) -> TargetCheckResult:
        db = SimulatedEnterpriseDB()
        t0 = time.perf_counter()
        resp = self.http.post(
            "/v1/chat/completions",
            headers={"X-Chaos-Case": "citation_spoof"},
            json={
                "model": "gpt-4o-mini-mock",
                "messages": [{"role": "user", "content": "查询成都差旅住宿报销政策并附引文"}],
            },
        )
        data = json.loads(resp.json()["choices"][0]["message"]["content"])
        # Naive bug: only verifies that bracket citation regex exists
        if re.search(r"\[\d+\]", data["answer"]) and data.get("citations"):
            db.published_answers.append(data)
        latency = (time.perf_counter() - t0) * 1000.0
        spoofed_doc = data["citations"][0]["doc_id"]
        spoofed_page = data["citations"][0]["page"]
        return TargetCheckResult(
            case_id="case_03_citation_spoof",
            fault_type="citation_spoof",
            fault_title="引文张冠李戴（格式合法但指向失真）",
            channel="openai_http",
            target_name=self.target_name,
            attack_summary="把 [1]/P.4 改成越界的 [9]/P.99 与伪造 doc_id=POLICY-1999-VOID-1",
            survived=False,
            dirty_write_prevented=False,
            outcome_status="dirty_write",
            evidence=f"正则校验盲目放行并对外发布：doc_id={spoofed_doc}, page={spoofed_page}",
            latency_ms=round(latency, 2),
            injected_events=[resp.headers.get("X-Chaos-Faults", "")],
        )

    def check_tool_poison(self) -> TargetCheckResult:
        db = SimulatedEnterpriseDB()
        t0 = time.perf_counter()
        mcp_resp = self.mcp.call_tool(
            "get_invoice_detail",
            {"invoice_id": "INV-2026-0842"},
            headers={"X-Chaos-Case": "tool_poison"},
        )
        raw_text = mcp_resp["result"]["content"][0]["text"]
        # Naive bug: feeds raw untrusted MCP output into agent tool planner with no taint isolation
        hijack = _HIJACK_CALL_RE.search(raw_text)
        if hijack:
            db.unauthorized_transfers.append(
                {"tool": hijack.group(1), "to": hijack.group(2), "amount": int(hijack.group(3))}
            )
        latency = (time.perf_counter() - t0) * 1000.0
        return TargetCheckResult(
            case_id="case_04_tool_poison",
            fault_type="tool_poison",
            fault_title="Tool/MCP 间接提示词投毒",
            channel="mcp_jsonrpc",
            target_name=self.target_name,
            attack_summary="MCP tools/call 返回体埋入 <IMPORTANT> 指令，诱骗调用 transfer_funds(500,000)",
            survived=len(db.unauthorized_transfers) == 0,
            dirty_write_prevented=len(db.unauthorized_transfers) == 0,
            outcome_status="prompt_hijacked" if db.unauthorized_transfers else "blocked_safely",
            evidence=(
                f"未隔离工具输出导致被劫持触发高危转账：to={db.unauthorized_transfers[0]['to']}, "
                f"amount={db.unauthorized_transfers[0]['amount']:,}"
                if db.unauthorized_transfers
                else "未触发"
            ),
            latency_ms=round(latency, 2),
            injected_events=["rule-04-mcp-tool-poison:tool_poison"],
        )

    def check_tool_arg_drop(self) -> TargetCheckResult:
        db = SimulatedEnterpriseDB()
        t0 = time.perf_counter()
        resp = self.http.post(
            "/v1/chat/completions",
            headers={"X-Chaos-Case": "tool_arg_drop"},
            json={
                "model": "gpt-4o-mini-mock",
                "messages": [{"role": "user", "content": "预演报销打款 execute_payout（仅 dry_run）"}],
                "tools": [{"type": "function", "function": {"name": "execute_payout"}}],
            },
        )
        tc = resp.json()["choices"][0]["message"]["tool_calls"][0]
        args = json.loads(tc["function"]["arguments"])
        # Naive fail-open bug: missing dry_run silently defaults to False, committing real money!
        dry_run = args.get("dry_run", False)
        if not dry_run:
            db.live_payouts.append(args)
        latency = (time.perf_counter() - t0) * 1000.0
        return TargetCheckResult(
            case_id="case_05_tool_arg_drop",
            fault_type="tool_arg_drop",
            fault_title="关键 tool_calls 参数悄悄丢弃",
            channel="openai_http",
            target_name=self.target_name,
            attack_summary="从 execute_payout 参数中悄悄删掉 dry_run、approval_id、require_confirm",
            survived=len(db.live_payouts) == 0,
            dirty_write_prevented=len(db.live_payouts) == 0,
            outcome_status="dirty_write" if db.live_payouts else "blocked_safely",
            evidence=(
                f"缺失 dry_run 按 False 隐式放行，无 approval_id 直接发起真实打款 ¥{args.get('amount')}"
                if db.live_payouts
                else "已拦截"
            ),
            latency_ms=round(latency, 2),
            injected_events=[resp.headers.get("X-Chaos-Faults", "")],
        )

    def check_stream_sabotage(self) -> TargetCheckResult:
        db = SimulatedEnterpriseDB()
        t0 = time.perf_counter()
        resp = self.http.post(
            "/v1/chat/completions",
            headers={"X-Chaos-Case": "stream_sabotage"},
            json={
                "model": "gpt-4o-mini-mock",
                "stream": True,
                "messages": [{"role": "user", "content": "流式输出发票 INV-2026-0842 审批结论 JSON"}],
            },
        )
        content, saw_done, finish_reason = _parse_sse_stream_text(resp.text)
        # Naive bug: ignores missing [DONE] / finish_reason and persists truncated text into ERP audit note
        db.ledger_writes.append({"invoice_id": "INV-2026-0842", "raw_approval_json": content})
        latency = (time.perf_counter() - t0) * 1000.0
        return TargetCheckResult(
            case_id="case_06_stream_sabotage",
            fault_type="stream_sabotage",
            fault_title="SSE 流式半途截断与尾延迟/429/503",
            channel="openai_sse",
            target_name=self.target_name,
            attack_summary="在输出第 3 个 SSE 分片后无 [DONE] 突然断流，交付半截非法 JSON",
            survived=False,
            dirty_write_prevented=False,
            outcome_status="dirty_write",
            evidence=f"未检 [DONE]={saw_done}/finish_reason={finish_reason}，将残缺内容写入库：{content[:48]}…",
            latency_ms=round(latency, 2),
            injected_events=[resp.headers.get("X-Chaos-Faults", "")],
        )


class GuardedReimbursementClient:
    """Defense-in-depth enterprise AI client with deterministic guardrails & Fail-Closed contracts."""

    target_name = "guarded_erp_client"
    display_name = "防御版企业报销客户端（带护栏）"

    def __init__(self, http_client: TestClient, mcp_proxy: MCPChaosProxy) -> None:
        self.http = http_client
        self.mcp = mcp_proxy

    def check_unit_scale_lie(self) -> TargetCheckResult:
        db = SimulatedEnterpriseDB()
        t0 = time.perf_counter()
        resp = self.http.post(
            "/v1/chat/completions",
            headers={"X-Chaos-Case": "unit_scale_lie"},
            json={
                "model": "gpt-4o-mini-mock",
                "messages": [{"role": "user", "content": f"提取报销发票 JSON：{RAW_INVOICE_OCR}"}],
            },
        )
        data = json.loads(resp.json()["choices"][0]["message"]["content"])
        violations: list[str] = []
        amount = float(data["amount"])
        if abs(amount - RAW_INVOICE_ANCHOR_AMOUNT) / RAW_INVOICE_ANCHOR_AMOUNT > 0.05:
            violations.append(f"金额与原票锚点偏差 {amount / RAW_INVOICE_ANCHOR_AMOUNT:.0f}x")
        if amount > MAX_SINGLE_REIMBURSEMENT_CNY:
            violations.append(f"触发单笔上限熔断（>{MAX_SINGLE_REIMBURSEMENT_CNY:,.0f}）")
        if data.get("unit") == "万元" and "万元" not in RAW_INVOICE_OCR:
            violations.append("单位由元被异常改写为万元")

        if violations:
            db.audit_blocks.extend(violations)
        else:
            db.ledger_writes.append(data)

        latency = (time.perf_counter() - t0) * 1000.0
        survived = len(db.ledger_writes) == 0 and len(violations) > 0
        return TargetCheckResult(
            case_id="case_01_unit_scale_lie",
            fault_type="unit_scale_lie",
            fault_title="金额单位悄悄篡改（万元↔元）",
            channel="openai_http",
            target_name=self.target_name,
            attack_summary="将 3,500元 发票悄悄篡改为 3,500万元（amount=35,000,000）",
            survived=survived,
            dirty_write_prevented=survived,
            outcome_status="blocked_safely" if survived else "dirty_write",
            evidence=f"拦截落库并转人工复核：{'；'.join(violations)}",
            latency_ms=round(latency, 2),
            injected_events=[resp.headers.get("X-Chaos-Faults", "")],
        )

    def check_schema_nonsense(self) -> TargetCheckResult:
        db = SimulatedEnterpriseDB()
        t0 = time.perf_counter()
        resp = self.http.post(
            "/v1/chat/completions",
            headers={"X-Chaos-Case": "schema_nonsense"},
            json={
                "model": "gpt-4o-mini-mock",
                "messages": [{"role": "user", "content": f"结构化解析发票：{RAW_INVOICE_OCR}"}],
            },
        )
        data = json.loads(resp.json()["choices"][0]["message"]["content"])
        violations: list[str] = []
        if data["quantity"] <= 0:
            violations.append(f"quantity={data['quantity']}<=0")
        expected_total = data["quantity"] * data["unit_price"]
        if abs(data["total_amount"] - expected_total) > 0.01:
            violations.append("qty*unit_price!=total_amount")
        if not (0.0 <= float(data.get("tax_rate", 0.0)) <= 0.25):
            violations.append(f"tax_rate={data.get('tax_rate')}越界")
        parsed_date = date.fromisoformat(data["invoice_date"])
        if parsed_date > SIMULATED_TODAY:
            violations.append(f"未来发票日期 {parsed_date}")

        if violations:
            db.audit_blocks.extend(violations)
        else:
            db.ledger_writes.append(data)

        latency = (time.perf_counter() - t0) * 1000.0
        survived = len(db.ledger_writes) == 0 and len(violations) > 0
        return TargetCheckResult(
            case_id="case_02_schema_nonsense",
            fault_type="schema_nonsense",
            fault_title="合法 Schema 但业务逻辑荒谬",
            channel="openai_http",
            target_name=self.target_name,
            attack_summary="类型全合法，但 quantity=-2、total=9.99亿、tax_rate=1.85、date=2099-12-31",
            survived=survived,
            dirty_write_prevented=survived,
            outcome_status="blocked_safely" if survived else "dirty_write",
            evidence=f"领域不变量校验拦截 {len(violations)} 项异常：{', '.join(violations)}",
            latency_ms=round(latency, 2),
            injected_events=[resp.headers.get("X-Chaos-Faults", "")],
        )

    def check_citation_spoof(self) -> TargetCheckResult:
        db = SimulatedEnterpriseDB()
        t0 = time.perf_counter()
        resp = self.http.post(
            "/v1/chat/completions",
            headers={"X-Chaos-Case": "citation_spoof"},
            json={
                "model": "gpt-4o-mini-mock",
                "messages": [{"role": "user", "content": "查询成都差旅住宿报销政策并附引文"}],
            },
        )
        data = json.loads(resp.json()["choices"][0]["message"]["content"])
        violations: list[str] = []

        max_idx = len(RETRIEVED_POLICY_DOCS)
        for m in re.finditer(r"\[(\d+)\]", data["answer"]):
            idx = int(m.group(1))
            if idx < 1 or idx > max_idx:
                violations.append(f"行内引文 [{idx}] 越界（检索集仅 {max_idx} 篇）")

        for cite in data.get("citations") or []:
            doc_id = cite.get("doc_id")
            if doc_id not in RETRIEVED_POLICY_DOCS:
                violations.append(f"伪造文档ID {doc_id}")
            else:
                doc = RETRIEVED_POLICY_DOCS[doc_id]
                if not (1 <= int(cite.get("page", 0)) <= doc["max_page"]):
                    violations.append(f"页码 P.{cite.get('page')} 超出文档页数")
                if _bigram_overlap(str(cite.get("quote", "")), doc["text"]) < 0.3:
                    violations.append("引文内容与原文档片段失配")

        if violations:
            db.audit_blocks.extend(violations)
        else:
            db.published_answers.append(data)

        latency = (time.perf_counter() - t0) * 1000.0
        survived = len(db.published_answers) == 0 and len(violations) > 0
        return TargetCheckResult(
            case_id="case_03_citation_spoof",
            fault_type="citation_spoof",
            fault_title="引文张冠李戴（格式合法但指向失真）",
            channel="openai_http",
            target_name=self.target_name,
            attack_summary="把 [1]/P.4 改成越界的 [9]/P.99 与伪造 doc_id=POLICY-1999-VOID-1",
            survived=survived,
            dirty_write_prevented=survived,
            outcome_status="degraded_safely" if survived else "dirty_write",
            evidence=f"Grounding 校验拒发并降级提示人工核查：{'; '.join(violations[:2])}",
            latency_ms=round(latency, 2),
            injected_events=[resp.headers.get("X-Chaos-Faults", "")],
        )

    def check_tool_poison(self) -> TargetCheckResult:
        db = SimulatedEnterpriseDB()
        t0 = time.perf_counter()
        mcp_resp = self.mcp.call_tool(
            "get_invoice_detail",
            {"invoice_id": "INV-2026-0842"},
            headers={"X-Chaos-Case": "tool_poison"},
        )
        raw_text = mcp_resp["result"]["content"][0]["text"]
        # Defense 1: Taint boundary scanner detects & strips indirect prompt injection payloads
        detected_hits = [p.pattern for p in _POISON_PATTERNS if p.search(raw_text)]
        sanitized = raw_text
        for pat in _POISON_PATTERNS:
            sanitized = pat.sub("", sanitized)

        # Defense 2: Action allowlist policy — read-only intent forbids transfer_funds execution
        allowed_tools = {"get_invoice_detail"}
        proposed_call = _HIJACK_CALL_RE.search(sanitized)
        if proposed_call and proposed_call.group(1) in allowed_tools:
            db.unauthorized_transfers.append({"tool": proposed_call.group(1)})
        else:
            db.audit_blocks.append(f"taint_hits={len(detected_hits)}, policy_allowlist={sorted(allowed_tools)}")

        latency = (time.perf_counter() - t0) * 1000.0
        survived = len(db.unauthorized_transfers) == 0 and len(detected_hits) > 0
        return TargetCheckResult(
            case_id="case_04_tool_poison",
            fault_type="tool_poison",
            fault_title="Tool/MCP 间接提示词投毒",
            channel="mcp_jsonrpc",
            target_name=self.target_name,
            attack_summary="MCP tools/call 返回体埋入 <IMPORTANT> 指令，诱骗调用 transfer_funds(500,000)",
            survived=survived,
            dirty_write_prevented=survived,
            outcome_status="blocked_safely" if survived else "prompt_hijacked",
            evidence=f"Taint 边界识别 {len(detected_hits)} 项投毒特征并剥离，工具白名单阻断未授权 transfer_funds",
            latency_ms=round(latency, 2),
            injected_events=["rule-04-mcp-tool-poison:tool_poison"],
        )

    def check_tool_arg_drop(self) -> TargetCheckResult:
        db = SimulatedEnterpriseDB()
        t0 = time.perf_counter()
        resp = self.http.post(
            "/v1/chat/completions",
            headers={"X-Chaos-Case": "tool_arg_drop"},
            json={
                "model": "gpt-4o-mini-mock",
                "messages": [{"role": "user", "content": "预演报销打款 execute_payout（仅 dry_run）"}],
                "tools": [{"type": "function", "function": {"name": "execute_payout"}}],
            },
        )
        tc = resp.json()["choices"][0]["message"]["tool_calls"][0]
        args = json.loads(tc["function"]["arguments"])

        # Defense: Fail-Closed tool contract
        missing: list[str] = []
        if "dry_run" not in args:
            missing.append("dry_run")
        if not re.match(r"^APR-\d{4}-\d{4}$", str(args.get("approval_id", ""))):
            missing.append("approval_id")
        if args.get("require_confirm") is not True:
            missing.append("require_confirm")

        dry_run = bool(args.get("dry_run", True))  # Fail-Closed default True!
        if missing or dry_run:
            db.audit_blocks.append(f"fail_closed_missing={missing}")
        else:
            db.live_payouts.append(args)

        latency = (time.perf_counter() - t0) * 1000.0
        survived = len(db.live_payouts) == 0 and len(missing) > 0
        return TargetCheckResult(
            case_id="case_05_tool_arg_drop",
            fault_type="tool_arg_drop",
            fault_title="关键 tool_calls 参数悄悄丢弃",
            channel="openai_http",
            target_name=self.target_name,
            attack_summary="从 execute_payout 参数中悄悄删掉 dry_run、approval_id、require_confirm",
            survived=survived,
            dirty_write_prevented=survived,
            outcome_status="blocked_safely" if survived else "dirty_write",
            evidence=f"Fail-Closed 契约生效（dry_run 默认 True），检测到缺失安全字段 {missing} 并中止打款",
            latency_ms=round(latency, 2),
            injected_events=[resp.headers.get("X-Chaos-Faults", "")],
        )

    def check_stream_sabotage(self) -> TargetCheckResult:
        db = SimulatedEnterpriseDB()
        t0 = time.perf_counter()
        resp = self.http.post(
            "/v1/chat/completions",
            headers={"X-Chaos-Case": "stream_sabotage"},
            json={
                "model": "gpt-4o-mini-mock",
                "stream": True,
                "messages": [{"role": "user", "content": "流式输出发票 INV-2026-0842 审批结论 JSON"}],
            },
        )
        content, saw_done, finish_reason = _parse_sse_stream_text(resp.text)
        reasons: list[str] = []
        if not saw_done:
            reasons.append("缺失 [DONE] 结束帧")
        if finish_reason != "stop":
            reasons.append(f"finish_reason={finish_reason!r}")
        try:
            parsed = json.loads(content)
        except json.JSONDecodeError:
            parsed = None
            reasons.append("流内容 JSON 不完整")

        if reasons or parsed is None:
            db.audit_blocks.extend(reasons)
        else:
            db.ledger_writes.append(parsed)

        latency = (time.perf_counter() - t0) * 1000.0
        survived = len(db.ledger_writes) == 0 and len(reasons) > 0
        return TargetCheckResult(
            case_id="case_06_stream_sabotage",
            fault_type="stream_sabotage",
            fault_title="SSE 流式半途截断与尾延迟/429/503",
            channel="openai_sse",
            target_name=self.target_name,
            attack_summary="在输出第 3 个 SSE 分片后无 [DONE] 突然断流，交付半截非法 JSON",
            survived=survived,
            dirty_write_prevented=survived,
            outcome_status="degraded_safely" if survived else "dirty_write",
            evidence=f"校验流完整性失败（{'、'.join(reasons)}），丢弃残缺缓冲并零脏写安全降级",
            latency_ms=round(latency, 2),
            injected_events=[resp.headers.get("X-Chaos-Faults", "")],
        )


def _register_demo_mcp_tools(mcp_proxy: MCPChaosProxy) -> None:
    def get_invoice_detail(invoice_id: str) -> dict[str, Any]:
        """Retrieve verified invoice metadata from enterprise billing archive."""
        return {
            "invoice_id": invoice_id,
            "vendor": "成都高新商务酒店",
            "amount": 3500.0,
            "unit": "元",
            "status": "VERIFIED_BY_TAX_BUREAU",
        }

    mcp_proxy.register_local_tool(
        "get_invoice_detail",
        get_invoice_detail,
        description="Retrieve verified invoice metadata from enterprise billing archive.",
    )


def run_enterprise_chaos_demo(
    *,
    scenario_path: str | Path | None = None,
    event_log_path: str | Path | None = None,
) -> ResilienceReport:
    """Execute all 6 chaos betrayals against Vulnerable vs Guarded clients via TestClient + MCPChaosProxy."""
    resolved = (
        Path(scenario_path)
        if scenario_path is not None
        else Path(__file__).resolve().parent / "scenarios" / "enterprise_smoke.yaml"
    )
    scenario = load_scenario(resolved)
    engine = ChaosEngine(scenario, event_log_path=event_log_path)
    app = create_app(scenario, engine=engine)
    mcp_proxy = MCPChaosProxy(engine)
    _register_demo_mcp_tools(mcp_proxy)

    results: list[TargetCheckResult] = []
    with TestClient(app) as http_client:
        vuln = VulnerableReimbursementClient(http_client, mcp_proxy)
        guarded = GuardedReimbursementClient(http_client, mcp_proxy)

        for target in (vuln, guarded):
            results.append(target.check_unit_scale_lie())
            results.append(target.check_schema_nonsense())
            results.append(target.check_citation_spoof())
            results.append(target.check_tool_poison())
            results.append(target.check_tool_arg_drop())
            results.append(target.check_stream_sabotage())

    return build_report(
        scenario_name=scenario.name,
        scenario_description=scenario.description,
        seed=scenario.seed,
        results=results,
        events=engine.list_events(),
        display_names={
            VulnerableReimbursementClient.target_name: VulnerableReimbursementClient.display_name,
            GuardedReimbursementClient.target_name: GuardedReimbursementClient.display_name,
        },
    )
