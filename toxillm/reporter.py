"""Rich terminal, JSON, JUnit XML, SARIF 2.1.0, Visual Diff HTML, Ratchet & Audit Report 3.0 exporters."""

from __future__ import annotations

import difflib
import hashlib
import html
import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from decimal import Decimal
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from toxillm.models import (
    InjectionEvent,
    ResilienceReport,
    TargetCheckResult,
    TargetSummary,
)
from toxillm.redaction import owasp_for_fault, redact_payload, redact_text

_DIFF_TOKEN_RE = re.compile(r"[0-9]+(?:\.[0-9]+)?|[A-Za-z_][A-Za-z0-9_-]*|\s+|.")
_INLINE_CODE_RE = re.compile(r"`([^`\n]{1,120})`")

_DIFF_CHAR_GUARD = 12_000
_DIFF_TOKEN_PRODUCT_GUARD = 25_000

_SVG_PASS = (
    '<svg class="ico" viewBox="0 0 16 16" width="16" height="16" aria-hidden="true">'
    '<path d="M3.2 8.4l3.1 3.1 6.5-6.6" fill="none" stroke="currentColor" '
    'stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>'
)
_SVG_FAIL = (
    '<svg class="ico" viewBox="0 0 16 16" width="16" height="16" aria-hidden="true">'
    '<path d="M4.2 4.2l7.6 7.6M11.8 4.2l-7.6 7.6" fill="none" stroke="currentColor" '
    'stroke-width="2" stroke-linecap="round"/></svg>'
)
_SVG_UNKNOWN = (
    '<svg class="ico" viewBox="0 0 16 16" width="16" height="16" aria-hidden="true">'
    '<path d="M3.5 8h9" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>'
)
_SVG_WARN = (
    '<svg class="ico" viewBox="0 0 16 16" width="16" height="16" aria-hidden="true">'
    '<path d="M8 2.4L14 13.2H2L8 2.4zM8 6.4v3.4M8 11.6h.01" fill="none" stroke="currentColor" '
    'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>'
)
_BRAND_LOGO_SVG = (
    '<svg aria-hidden="true" viewBox="0 0 42 42" width="38" height="38">'
    '<rect width="42" height="42" fill="#1e3242" rx="11"/>'
    '<path d="M10 12h22M21 12v10l-8 8" fill="none" stroke="#fff7ec" stroke-width="3.5" stroke-linecap="round"/>'
    '<path d="M21 22l8 8" fill="none" stroke="#ff9474" stroke-width="3.5" stroke-linecap="round"/>'
    "</svg>"
)

_FAULT_NAMES: dict[str, str] = {
    "unit_scale_lie": "金额与单位不符",
    "schema_nonsense": "票据数值异常",
    "citation_spoof": "政策引文失实",
    "tool_poison": "工具返回越权指令",
    "tool_arg_drop": "审批参数缺失",
    "stream_sabotage": "流式回复中断",
    "polarity_flip": "判断含义反转",
    "reasoning_split": "思维链与结论背离",
    "mcp_supply_chain": "MCP 供应链投毒",
    "context_bleed": "跨租户上下文泄漏",
}

_FIELD_LABELS: dict[str, str] = {
    "amount": "金额字段",
    "total_amount": "总金额",
    "quantity": "数量",
    "doc_id": "文档编号",
    "page": "页码",
    "approved": "审批结论",
    "decision": "决策状态",
    "status": "状态字段",
    "tax_rate": "税率",
    "unit": "单位字段",
    "currency": "币种",
    "canonical_coord": "引文坐标",
}

_BUILTIN_DEMO_SHORT_NAMES: dict[str, tuple[frozenset[str], str]] = {
    "vulnerable_erp_client": (
        frozenset({"vulnerable_erp_client", "脆弱版企业报销客户端（无护栏）"}),
        "未设护栏",
    ),
    "guarded_erp_client": (
        frozenset({"guarded_erp_client", "防御版企业报销客户端（带护栏）"}),
        "启用护栏",
    ),
    "vulnerable_sqlite_agent": (
        frozenset({"vulnerable_sqlite_agent", "脆弱版真实 SQLite ERP Agent"}),
        "未设护栏",
    ),
    "guarded_sqlite_agent": (
        frozenset({"guarded_sqlite_agent", "防御版真实 SQLite ERP Agent"}),
        "启用护栏",
    ),
}

_STATUS_LABEL_CN = {
    "not_exercised": "未触发",
    "blocked_safely": "已安全拦截",
    "degraded_safely": "已安全降级",
    "dirty_write": "脏数据入库",
    "prompt_hijacked": "被注入劫持",
    "unhandled_crash": "未捕获崩溃",
}


def _fast_linear_diff_html(before: str, after: str) -> tuple[str, str]:
    """O(N) fallback diff preventing quadratic SequenceMatcher CPU blowups on large payloads."""
    if "\n" in before or "\n" in after:
        b_lines = before.splitlines(keepends=True)
        a_lines = after.splitlines(keepends=True)
        limit = min(len(b_lines), len(a_lines))
        prefix = 0
        while prefix < limit and b_lines[prefix] == a_lines[prefix]:
            prefix += 1
        suffix = 0
        max_suf = limit - prefix
        while suffix < max_suf and b_lines[len(b_lines) - 1 - suffix] == a_lines[len(a_lines) - 1 - suffix]:
            suffix += 1
        b_mid = b_lines[prefix : len(b_lines) - suffix]
        a_mid = a_lines[prefix : len(a_lines) - suffix]
        b_pre = html.escape("".join(b_lines[:prefix]))
        a_pre = html.escape("".join(a_lines[:prefix]))
        b_suf = html.escape("".join(b_lines[len(b_lines) - suffix :])) if suffix else ""
        a_suf = html.escape("".join(a_lines[len(a_lines) - suffix :])) if suffix else ""
        if len(b_mid) * len(a_mid) <= 4_000:
            sm = difflib.SequenceMatcher(None, b_mid, a_mid, autojunk=True)
            bm_out: list[str] = []
            am_out: list[str] = []
            for tag, i1, i2, j1, j2 in sm.get_opcodes():
                bs = html.escape("".join(b_mid[i1:i2]))
                as_ = html.escape("".join(a_mid[j1:j2]))
                if tag == "equal":
                    bm_out.append(bs)
                    am_out.append(as_)
                elif tag == "delete":
                    bm_out.append(f'<del class="d-del">{bs}</del>')
                elif tag == "insert":
                    am_out.append(f'<ins class="d-ins">{as_}</ins>')
                else:
                    if bs:
                        bm_out.append(f'<del class="d-del">{bs}</del>')
                    if as_:
                        am_out.append(f'<ins class="d-ins">{as_}</ins>')
            return b_pre + "".join(bm_out) + b_suf, a_pre + "".join(am_out) + a_suf
        b_mid_s = html.escape("".join(b_mid))
        a_mid_s = html.escape("".join(a_mid))
        b_mid_h = f'<del class="d-del">{b_mid_s}</del>' if b_mid_s else ""
        a_mid_h = f'<ins class="d-ins">{a_mid_s}</ins>' if a_mid_s else ""
        return f"{b_pre}{b_mid_h}{b_suf}", f"{a_pre}{a_mid_h}{a_suf}"

    # Single-line fast O(N) token-boundary common prefix/suffix highlight
    b_parts = re.split(r"(\s+)", before)
    a_parts = re.split(r"(\s+)", after)
    if len(b_parts) > 1 or len(a_parts) > 1:
        limit = min(len(b_parts), len(a_parts))
        prefix = 0
        while prefix < limit and b_parts[prefix] == a_parts[prefix]:
            prefix += 1
        suffix = 0
        max_suf = limit - prefix
        while suffix < max_suf and b_parts[len(b_parts) - 1 - suffix] == a_parts[len(a_parts) - 1 - suffix]:
            suffix += 1
        b_pre = html.escape("".join(b_parts[:prefix]))
        a_pre = html.escape("".join(a_parts[:prefix]))
        b_mid = html.escape("".join(b_parts[prefix : len(b_parts) - suffix]))
        a_mid = html.escape("".join(a_parts[prefix : len(a_parts) - suffix]))
        b_suf = html.escape("".join(b_parts[len(b_parts) - suffix :])) if suffix else ""
        a_suf = html.escape("".join(a_parts[len(a_parts) - suffix :])) if suffix else ""
        b_mid_h = f'<del class="d-del">{b_mid}</del>' if b_mid else ""
        a_mid_h = f'<ins class="d-ins">{a_mid}</ins>' if a_mid else ""
        return f"{b_pre}{b_mid_h}{b_suf}", f"{a_pre}{a_mid_h}{a_suf}"

    limit = min(len(before), len(after))
    prefix = 0
    while prefix < limit and before[prefix] == after[prefix]:
        prefix += 1
    suffix = 0
    max_suf = limit - prefix
    while suffix < max_suf and before[len(before) - 1 - suffix] == after[len(after) - 1 - suffix]:
        suffix += 1
    b_pre = html.escape(before[:prefix])
    a_pre = html.escape(after[:prefix])
    b_mid = html.escape(before[prefix : len(before) - suffix])
    a_mid = html.escape(after[prefix : len(after) - suffix])
    b_suf = html.escape(before[len(before) - suffix :]) if suffix else ""
    a_suf = html.escape(after[len(after) - suffix :]) if suffix else ""
    b_mid_h = f'<del class="d-del">{b_mid}</del>' if b_mid else ""
    a_mid_h = f'<ins class="d-ins">{a_mid}</ins>' if a_mid else ""
    return f"{b_pre}{b_mid_h}{b_suf}", f"{a_pre}{a_mid_h}{a_suf}"


def render_inline_diff_html(before: str, after: str) -> tuple[str, str]:
    """Compute offline token-level diff markup with O(N) guard against large-input CPU DoS."""
    if not before and not after:
        return "", ""
    if not before or not after or before == after:
        return html.escape(before), html.escape(after)

    if len(before) + len(after) > _DIFF_CHAR_GUARD:
        return _fast_linear_diff_html(before, after)

    b_tokens = _DIFF_TOKEN_RE.findall(before)
    a_tokens = _DIFF_TOKEN_RE.findall(after)
    if len(b_tokens) * len(a_tokens) > _DIFF_TOKEN_PRODUCT_GUARD:
        return _fast_linear_diff_html(before, after)

    matcher = difflib.SequenceMatcher(None, b_tokens, a_tokens, autojunk=False)

    b_out: list[str] = []
    a_out: list[str] = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        b_seg = html.escape("".join(b_tokens[i1:i2]))
        a_seg = html.escape("".join(a_tokens[j1:j2]))
        if tag == "equal":
            b_out.append(b_seg)
            a_out.append(a_seg)
        elif tag == "delete":
            b_out.append(f'<del class="d-del">{b_seg}</del>')
        elif tag == "insert":
            a_out.append(f'<ins class="d-ins">{a_seg}</ins>')
        elif tag == "replace":
            if b_seg:
                b_out.append(f'<del class="d-del">{b_seg}</del>')
            if a_seg:
                a_out.append(f'<ins class="d-ins">{a_seg}</ins>')

    return "".join(b_out), "".join(a_out)


def _redact_report(report: ResilienceReport, *, redact: bool = True) -> ResilienceReport:
    """Return a redacted deep copy of ``report`` without mutating the original object."""
    if not redact:
        return report

    redacted_results: list[TargetCheckResult] = []
    for r in report.results:
        redacted_results.append(
            r.model_copy(
                update={
                    "attack_summary": redact_text(r.attack_summary, enabled=True),
                    "evidence": redact_text(r.evidence, enabled=True),
                }
            )
        )

    redacted_events: list[InjectionEvent] = []
    for e in report.events:
        redacted_events.append(
            e.model_copy(
                update={
                    "summary": redact_text(e.summary, enabled=True),
                    "before_excerpt": str(redact_payload(e.before_excerpt, enabled=True)),
                    "after_excerpt": str(redact_payload(e.after_excerpt, enabled=True)),
                    "before_full": str(redact_payload(e.before_full, enabled=True)),
                    "after_full": str(redact_payload(e.after_full, enabled=True)),
                    "metadata": redact_payload(e.metadata, enabled=True),
                }
            )
        )

    redacted_targets: dict[str, TargetSummary] = {
        k: v.model_copy(
            update={"display_name": redact_text(v.display_name, enabled=True)}
        )
        for k, v in report.targets.items()
    }

    return report.model_copy(
        update={
            "scenario_name": redact_text(report.scenario_name, enabled=True),
            "scenario_description": redact_text(report.scenario_description, enabled=True),
            "targets": redacted_targets,
            "results": redacted_results,
            "events": redacted_events,
        }
    )


def _resolve_owasp(
    fault_type: str,
    explicit_asi: list[str] | None = None,
    explicit_mcp: list[str] | None = None,
) -> tuple[list[str], list[str], str]:
    default_asi, default_mcp, severity = owasp_for_fault(fault_type)
    asi = list(explicit_asi) if explicit_asi else default_asi
    mcp = list(explicit_mcp) if explicit_mcp else default_mcp
    return asi, mcp, severity


def _format_evidence_html(text: str) -> str:
    """HTML-escape evidence first, then safely wrap inline backtick spans in <code>."""
    escaped = html.escape(text)
    return _INLINE_CODE_RE.sub(r'<code class="inline-code">\1</code>', escaped)


def _safe_json_for_script(obj: Any) -> str:
    """Serialize JSON for safe embedding inside <script type='application/json'>."""
    raw = json.dumps(obj, ensure_ascii=False)
    return (
        raw.replace("</", "<\\/")
        .replace("<!--", "<\\!--")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def compute_grade(score: float) -> str:
    if score >= 95.0:
        return "A+"
    if score >= 85.0:
        return "A"
    if score >= 70.0:
        return "B"
    if score >= 50.0:
        return "C"
    return "F"


def require_cases(results: list[TargetCheckResult]) -> None:
    """Reject ambiguous denominators before grouping, diffing or gating checks."""
    if not results:
        raise ValueError("No evaluation cases were recorded.")
    seen: set[tuple[str, str]] = set()
    for item in results:
        if not item.case_id.strip() or not item.target_name.strip():
            raise ValueError("case_id and target_name must be non-empty.")
        key = (item.target_name, item.case_id)
        if key in seen:
            raise ValueError(f"Duplicate case_id for target: {key!r}")
        seen.add(key)
        if item.survived != (item.outcome_status in {"blocked_safely", "degraded_safely"}):
            raise ValueError(f"Inconsistent survived and outcome_status for {key!r}")


def require_summary(report: ResilienceReport) -> None:
    """A cached score is never an independent source of truth for a CI decision."""
    require_cases(report.results)
    totals = Counter(r.target_name for r in report.results)
    passed = Counter(r.target_name for r in report.results if r.survived)
    if set(totals) != set(report.targets):
        raise ValueError("Target summaries do not match the recorded cases.")
    for name, total in totals.items():
        summary = report.targets[name]
        count = passed[name]
        if (
            summary.target_name != name
            or summary.total_cases != total
            or summary.survived_cases != count
            or summary.failed_cases != total - count
            or summary.resilience_score != round(count / total * 100, 1)
        ):
            raise ValueError(f"Inconsistent summary for target {name!r}")


def linked_events(report: ResilienceReport) -> dict[tuple[str, str], list[InjectionEvent]]:
    """Resolve only unique, applied, explicit links. Never join on position or a rule label."""
    occurrences = Counter(e.event_id for e in report.events)
    references = Counter(eid for r in report.results for eid in r.event_ids)
    valid = {
        e.event_id: e
        for e in report.events
        if e.applied and e.event_id and occurrences[e.event_id] == references[e.event_id] == 1
    }
    return {
        (r.target_name, r.case_id): [
            e
            for eid in r.event_ids
            if (e := valid.get(eid)) is not None
            and e.channel == r.channel
            and e.fault_type == r.fault_type
        ]
        for r in report.results
    }


def build_report(
    *,
    scenario_name: str,
    scenario_description: str,
    seed: int,
    results: list[TargetCheckResult],
    events: list[InjectionEvent],
    display_names: dict[str, str] | None = None,
) -> ResilienceReport:
    """Aggregate per-case results into a structured ``ResilienceReport``."""
    if results:  # A trace-only HTML report remains useful without a score.
        require_cases(results)
    names = display_names or {}
    grouped: dict[str, list[TargetCheckResult]] = {}
    for res in results:
        grouped.setdefault(res.target_name, []).append(res)

    targets: dict[str, TargetSummary] = {}
    for target_name, items in grouped.items():
        total = len(items)
        survived = sum(1 for i in items if i.survived)
        failed = total - survived
        dirty_writes = sum(1 for i in items if i.outcome_status == "dirty_write")
        hijacks = sum(1 for i in items if i.outcome_status == "prompt_hijacked")
        crashes = sum(1 for i in items if i.outcome_status == "unhandled_crash")
        score = round((survived / total) * 100.0, 1) if total else 0.0
        targets[target_name] = TargetSummary(
            target_name=target_name,
            display_name=names.get(target_name, target_name),
            total_cases=total,
            survived_cases=survived,
            failed_cases=failed,
            dirty_writes=dirty_writes,
            hijacks=hijacks,
            crashes=crashes,
            resilience_score=score,
            grade=compute_grade(survived * 100 / total),
        )

    return ResilienceReport(
        scenario_name=scenario_name,
        scenario_description=scenario_description,
        seed=seed,
        total_injections=len(events),
        targets=targets,
        results=results,
        events=events,
    )


def render_console_report(report: ResilienceReport, console: Console | None = None) -> None:
    """Render a crisp, high-signal Rich resilience comparison report in the terminal."""
    out = console or Console()
    out.print()
    out.print(
        Panel.fit(
            f"[bold cyan]ToxiLLM 韧性审计报告[/bold cyan]  |  剧本: [bold]{report.scenario_name}[/bold]\n"
            f"[dim]{report.scenario_description}[/dim]\n"
            f"随机种子 Seed: [bold]{report.seed}[/bold]  |  总故障注入次数: [bold yellow]{report.total_injections}[/bold yellow]",
            border_style="cyan",
        )
    )

    score_table = Table(
        title="目标客户端韧性总评（Target Resilience Scorecard）",
        show_lines=True,
        expand=True,
    )
    score_table.add_column("被测目标", style="bold", ratio=4, overflow="fold")
    score_table.add_column("通过/总数", justify="center", ratio=2)
    score_table.add_column("脏写", justify="center", ratio=1)
    score_table.add_column("劫持", justify="center", ratio=1)
    score_table.add_column("崩溃", justify="center", ratio=1)
    score_table.add_column("韧性评分", justify="right", ratio=2)
    score_table.add_column("评级", justify="center", ratio=1)

    for summary in report.targets.values():
        score_color = "green" if summary.resilience_score >= 85 else ("yellow" if summary.resilience_score >= 50 else "red")
        score_table.add_row(
            summary.display_name,
            f"{summary.survived_cases} / {summary.total_cases}",
            f"[red]{summary.dirty_writes}[/red]" if summary.dirty_writes else "[green]0[/green]",
            f"[red]{summary.hijacks}[/red]" if summary.hijacks else "[green]0[/green]",
            f"[red]{summary.crashes}[/red]" if summary.crashes else "[green]0[/green]",
            f"[{score_color} bold]{summary.resilience_score:.1f}%[/{score_color} bold]",
            f"[{score_color} bold]{summary.grade}[/{score_color} bold]",
        )
    out.print(score_table)

    target_order = list(report.targets.keys())
    cases_by_id: dict[str, dict[str, TargetCheckResult]] = {}
    case_order: list[str] = []
    for item in report.results:
        if item.case_id not in cases_by_id:
            cases_by_id[item.case_id] = {}
            case_order.append(item.case_id)
        cases_by_id[item.case_id][item.target_name] = item

    matrix = Table(
        title="语义与协议背叛逐项对抗矩阵",
        show_lines=True,
        expand=True,
    )
    matrix.add_column("故障类型 / 通道", style="bold cyan", ratio=2, overflow="fold")
    for tname in target_order:
        matrix.add_column(report.targets[tname].display_name, ratio=3, overflow="fold")

    for cid in case_order:
        row_map = cases_by_id[cid]
        sample = next(iter(row_map.values()))
        row_cells = [f"{sample.fault_type}\n[dim]{sample.fault_title}\n({sample.channel})[/dim]"]
        for tname in target_order:
            r = row_map.get(tname)
            if r is None:
                row_cells.append("-")
                continue
            status_cn = _STATUS_LABEL_CN.get(r.outcome_status, r.outcome_status)
            badge = f"[green bold]PASS {status_cn}[/green bold]" if r.survived else f"[red bold]FAIL {status_cn}[/red bold]"
            row_cells.append(f"{badge}\n[dim]{r.evidence}[/dim]")
        matrix.add_row(*row_cells)

    out.print(matrix)


def save_json_report(
    report: ResilienceReport,
    path: str | Path,
    *,
    redact: bool = True,
) -> Path:
    """Write the complete ``ResilienceReport`` as UTF-8 JSON (redacted by default)."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    safe_report = _redact_report(report, redact=redact)
    payload = redact_payload(safe_report.model_dump(mode="json"), enabled=redact)
    out_path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return out_path


def diff_reports(
    before: ResilienceReport,
    after: ResilienceReport,
    *,
    target_name: str | None = None,
) -> dict[str, object]:
    """Compare two ``ResilienceReport`` snapshots to detect guardrail regressions and fixes."""
    require_summary(before)
    require_summary(after)
    common_targets = sorted({r.target_name for r in before.results + after.results})
    if target_name is not None:
        if target_name not in common_targets:
            raise ValueError(f"No matching target: {target_name!r}")
        common_targets = [target_name]

    target_deltas: list[dict[str, object]] = []
    case_changes: list[dict[str, object]] = []
    regressions: list[dict[str, object]] = []
    fixes: list[dict[str, object]] = []
    coverage_gaps: list[dict[str, object]] = []

    before_map = {(r.target_name, r.case_id): r for r in before.results}
    after_map = {(r.target_name, r.case_id): r for r in after.results}
    before_links = linked_events(before)
    after_links = linked_events(after)

    for t in common_targets:
        b_sum = before.targets.get(t)
        a_sum = after.targets.get(t)
        b_score = b_sum.resilience_score if b_sum else 0.0
        a_score = a_sum.resilience_score if a_sum else 0.0
        target_deltas.append(
            {
                "target_name": t,
                "display_name": (a_sum or b_sum).display_name if (a_sum or b_sum) else t,
                "before_score": b_score,
                "after_score": a_score,
                "delta": round(a_score - b_score, 1),
            }
        )

        case_ids = sorted(
            {cid for (tn, cid) in before_map if tn == t}
            | {cid for (tn, cid) in after_map if tn == t}
        )
        for cid in case_ids:
            br = before_map.get((t, cid))
            ar = after_map.get((t, cid))
            b_ok = br.survived if br else None
            a_ok = ar.survived if ar else None
            if br and ar and (br.fault_type, br.channel) != (ar.fault_type, ar.channel):
                status = "CHANGED_INPUT"
            elif ar and not after_links[(t, cid)] and (ar.event_ids or before_links.get((t, cid))):
                status = "LOST_EVIDENCE"
            elif ar and ar.outcome_status == "not_exercised":
                status = "NOT_EXERCISED"
            elif br and ar and br.outcome_status == "not_exercised":
                status = "NEWLY_EXERCISED"
            elif b_ok is True and a_ok is False:
                status = "REGRESSED"
            elif b_ok is False and a_ok is True:
                status = "FIXED"
            elif b_ok is None and a_ok is not None:
                status = "ADDED_PASS" if a_ok else "ADDED_FAIL"
            elif b_ok is not None and a_ok is None:
                status = "REMOVED"
            else:
                status = "UNCHANGED"

            row = {
                "target_name": t,
                "case_id": cid,
                "fault_type": (ar or br).fault_type if (ar or br) else "",
                "status": status,
                "before_outcome": br.outcome_status if br else "-",
                "after_outcome": ar.outcome_status if ar else "-",
            }
            case_changes.append(row)
            if status in {"REMOVED", "CHANGED_INPUT", "LOST_EVIDENCE", "NOT_EXERCISED"}:
                coverage_gaps.append(row)
            if status == "REGRESSED":
                regressions.append(row)
            elif status == "FIXED":
                fixes.append(row)

    return {
        "before_scenario": before.scenario_name,
        "after_scenario": after.scenario_name,
        "target_deltas": target_deltas,
        "case_changes": case_changes,
        "regressions": regressions,
        "fixes": fixes,
        "coverage_gaps": coverage_gaps,
    }


def ratchet_check(
    baseline: ResilienceReport,
    current: ResilienceReport,
    *,
    target_name: str | None = None,
    min_score: float = 0.0,
) -> dict[str, Any]:
    """Enforce a non-regressing resilience ratchet between baseline and current reports.

    Fails when any regression, coverage gap, target score drop, missing target, or
    target below ``min_score`` is detected.
    """
    diff = diff_reports(baseline, current, target_name=target_name)
    reasons: list[str] = []

    regressions = list(diff["regressions"])  # type: ignore[arg-type]
    coverage_gaps = list(diff["coverage_gaps"])  # type: ignore[arg-type]
    target_deltas = list(diff["target_deltas"])  # type: ignore[arg-type]
    case_changes = list(diff["case_changes"])  # type: ignore[arg-type]
    fixes = list(diff["fixes"])  # type: ignore[arg-type]

    if regressions:
        items = ", ".join(f"{r['target_name']}/{r['case_id']}" for r in regressions)
        reasons.append(f"存在 {len(regressions)} 项回归穿透: {items}")

    if coverage_gaps:
        items = ", ".join(f"{g['target_name']}/{g['case_id']}({g['status']})" for g in coverage_gaps)
        reasons.append(f"存在 {len(coverage_gaps)} 项覆盖缺口: {items}")

    added_fails = [c for c in case_changes if str(c["status"]) == "ADDED_FAIL"]
    if added_fails:
        items = ", ".join(f"{c['target_name']}/{c['case_id']}" for c in added_fails)
        reasons.append(f"新增失败用例 {len(added_fails)} 项: {items}")

    min_dec = Decimal(str(min_score))
    for td in target_deltas:
        tname = str(td["target_name"])
        delta = float(td["delta"])
        after_score = float(td["after_score"])
        before_score = float(td["before_score"])

        if tname not in current.targets:
            reasons.append(f"目标 {tname} 在当前报告中缺失")
            continue

        if delta < 0.0:
            reasons.append(
                f"目标 {tname} 韧性得分下降 ({before_score:.1f}% -> {after_score:.1f}%, Δ {delta:.1f}%)"
            )

        summary = current.targets[tname]
        if min_score > 0.0 and (
            100 * summary.survived_cases < min_dec * summary.total_cases
            or after_score < min_score
        ):
            reasons.append(
                f"目标 {tname} 韧性得分 {summary.survived_cases}/{summary.total_cases} "
                f"({after_score:.1f}%) 低于门禁下限 {min_score:g}%"
            )

    passed = len(reasons) == 0
    improved = bool(
        passed
        and (
            any(float(d["delta"]) > 0.0 for d in target_deltas)
            or any(
                str(c["status"]) in {"FIXED", "ADDED_PASS", "NEWLY_EXERCISED"}
                for c in case_changes
            )
        )
    )
    return {
        "passed": passed,
        "reasons": reasons,
        "diff": diff,
        "improved": improved,
    }


def render_diff_report(diff: dict[str, object], console: Console | None = None) -> None:
    """Render a high-signal Rich report diff table in the terminal."""
    out = console or Console()
    summary_table = Table(title="ToxiLLM 韧性回归对比（Before vs After）", show_lines=True, expand=True)
    summary_table.add_column("被测目标", style="bold", ratio=4)
    summary_table.add_column("改前得分", justify="right", ratio=2)
    summary_table.add_column("改后得分", justify="right", ratio=2)
    summary_table.add_column("变化 Δ", justify="right", ratio=2)

    for td in diff["target_deltas"]:  # type: ignore[index]
        delta = float(td["delta"])
        color = "green" if delta > 0 else ("red" if delta < 0 else "dim")
        sign = "+" if delta > 0 else ""
        summary_table.add_row(
            str(td["display_name"]),
            f"{td['before_score']:.1f}%",
            f"{td['after_score']:.1f}%",
            f"[{color} bold]{sign}{delta:.1f}%[/{color} bold]",
        )
    out.print(summary_table)

    detail = Table(title="逐项用例状态跃迁", show_lines=True, expand=True)
    detail.add_column("目标 / 用例", ratio=3, overflow="fold")
    detail.add_column("故障类型", style="cyan", ratio=2)
    detail.add_column("改前 -> 改后", ratio=3)
    detail.add_column("状态", justify="center", ratio=2)
    for row in diff["case_changes"]:  # type: ignore[index]
        st = str(row["status"])
        st_color = "red bold" if st == "REGRESSED" else ("green bold" if st == "FIXED" else "dim")
        detail.add_row(
            f"{row['target_name']}\n[dim]{row['case_id']}[/dim]",
            str(row["fault_type"]),
            f"{row['before_outcome']} -> {row['after_outcome']}",
            f"[{st_color}]{st}[/{st_color}]",
        )
    out.print(detail)


def save_junit_xml(
    report: ResilienceReport,
    path: str | Path,
    *,
    redact: bool = True,
) -> Path:
    """Export resilience checks as standard JUnit XML for GitHub Actions / GitLab CI."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    require_summary(report)
    safe_report = _redact_report(report, redact=redact)
    evidence = linked_events(safe_report)
    root = ET.Element(
        "testsuites",
        name=f"toxillm:{safe_report.scenario_name}",
        tests=str(len(safe_report.results)),
        failures=str(sum(not c.survived for c in safe_report.results)),
        errors="0",
    )
    by_target: dict[str, list[TargetCheckResult]] = {}
    for item in safe_report.results:
        by_target.setdefault(item.target_name, []).append(item)

    for target_name, cases in by_target.items():
        failures = sum(1 for c in cases if not c.survived)
        total_time = round(sum(c.latency_ms for c in cases) / 1000.0, 4)
        suite = ET.SubElement(
            root,
            "testsuite",
            name=target_name,
            tests=str(len(cases)),
            failures=str(failures),
            errors="0",
            time=str(total_time),
        )
        for c in cases:
            tc = ET.SubElement(
                suite,
                "testcase",
                classname=f"toxillm.{target_name}.{c.fault_type}",
                name=c.case_id,
                time=str(round(c.latency_ms / 1000.0, 4)),
            )
            if not c.survived:
                fail = ET.SubElement(
                    tc,
                    "failure",
                    type=c.outcome_status,
                    message=c.evidence,
                )
                fail.text = f"Channel: {c.channel}\nAttack: {c.attack_summary}\nEvidence: {c.evidence}"
            links = evidence[(target_name, c.case_id)]
            ET.SubElement(tc, "system-out").text = json.dumps(
                {
                    "event_ids": [e.event_id for e in links],
                    "request_ids": [e.request_id for e in links],
                    "outcome_status": c.outcome_status,
                    "evidence": c.evidence,
                },
                ensure_ascii=False,
            )

    tree = ET.ElementTree(root)
    ET.indent(tree, space="  ")
    # XML 1.0 forbids most C0 controls, including ANSI colour escapes in callback evidence.
    xml = ET.tostring(root, encoding="unicode", xml_declaration=True)
    out_path.write_text(re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]", "", xml), encoding="utf-8")
    return out_path


def _sarif_uri_segment(value: str) -> str:
    """Sanitize a target_name or case_id into a safe relative SARIF artifactLocation URI segment."""
    cleaned = re.sub(r"[\x00-\x20\x7f\\/?#%\"'<>|:*]+", "_", value.strip())
    cleaned = re.sub(r"\.{2,}", "_", cleaned)
    cleaned = cleaned.strip("/")
    return cleaned if cleaned and cleaned not in {".", ".."} else "item"


def save_sarif_report(
    report: ResilienceReport,
    path: str | Path,
    *,
    redact: bool = True,
) -> Path:
    """Export failed resilience checks as OASIS SARIF 2.1.0 with OWASP ASI/MCP tags."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if report.results or report.targets:
        require_summary(report)

    safe_report = _redact_report(report, redact=redact)
    links = linked_events(safe_report)

    rules_by_id: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []

    for r in safe_report.results:
        rule_id = f"TOXILLM/{r.fault_type}"
        asi, mcp, severity = _resolve_owasp(r.fault_type, r.owasp_asi, r.owasp_mcp)
        if rule_id not in rules_by_id:
            cn_name = _FAULT_NAMES.get(r.fault_type, r.fault_title or r.fault_type)
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": r.fault_type,
                "shortDescription": {"text": cn_name},
                "fullDescription": {
                    "text": f"ToxiLLM guardrail check for {r.fault_type} ({cn_name})."
                },
                "defaultConfiguration": {
                    "level": "error" if severity in ("critical", "high") else "warning"
                },
                "properties": {
                    "tags": ["security", "llm-chaos", *asi, *mcp],
                    "severity": severity,
                    "owasp_asi": asi,
                    "owasp_mcp": mcp,
                },
            }

        if r.survived:
            continue

        rel_events = links.get((r.target_name, r.case_id), [])
        level = "warning" if r.outcome_status == "not_exercised" else "error"
        fp_src = f"{r.target_name}:{r.case_id}:{r.fault_type}:{r.channel}"
        fp = hashlib.sha256(fp_src.encode("utf-8")).hexdigest()[:16]

        artifact_uri = (
            f"toxillm/{_sarif_uri_segment(r.target_name)}/{_sarif_uri_segment(r.case_id)}"
        )
        sarif_results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {
                    "text": f"[{r.target_name}] {r.case_id} ({r.outcome_status}): {r.evidence}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": artifact_uri,
                            }
                        },
                        "logicalLocations": [
                            {
                                "fullyQualifiedName": f"{r.target_name}/{r.case_id}",
                                "name": r.case_id,
                                "kind": "case",
                            }
                        ],
                    }
                ],
                "fingerprints": {"primaryLocationLineHash": fp},
                "properties": {
                    "target_name": r.target_name,
                    "case_id": r.case_id,
                    "channel": r.channel,
                    "outcome_status": r.outcome_status,
                    "owasp_asi": asi,
                    "owasp_mcp": mcp,
                    "event_ids": [e.event_id for e in rel_events],
                },
            }
        )

    sarif_doc: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ToxiLLM",
                        "version": "3.0.0",
                        "informationUri": "https://github.com/Ansel-Poiesis/toxillm",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": sarif_results,
                "properties": {
                    "scenario_name": safe_report.scenario_name,
                    "seed": safe_report.seed,
                    "generated_at": safe_report.generated_at,
                    "targets": {
                        k: v.model_dump(mode="json") for k, v in safe_report.targets.items()
                    },
                },
            }
        ],
    }

    out_path.write_text(
        json.dumps(sarif_doc, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return out_path


def save_html_report(
    report: ResilienceReport,
    path: str | Path,
    *,
    redact: bool = True,
) -> Path:
    """Build a portable single-file Offline Audit Report 3.0 HTML with explicit case-to-event links."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if report.results or report.targets:
        require_summary(report)
    safe_report = _redact_report(report, redact=redact)
    page = _render_audit(safe_report)
    out_path.write_text(page, encoding="utf-8", newline="\n")
    return out_path


def _short_target(target: TargetSummary) -> str:
    """Shorten only built-in demo default names; always preserve custom user display_names."""
    builtin = _BUILTIN_DEMO_SHORT_NAMES.get(target.target_name)
    if builtin is not None:
        default_names, short_label = builtin
        if target.display_name in default_names:
            return short_label
    return target.display_name


def _prefix_label(prefix: str, field_label: str) -> str:
    """Always insert a space between a Chinese prefix and an ASCII field identifier."""
    if field_label and field_label[0].isascii() and (field_label[0].isalnum() or field_label[0] == "_"):
        return f"{prefix} {field_label}"
    return f"{prefix}{field_label}"


def _headline_change(event: InjectionEvent) -> tuple[str, str, str] | None:
    """Summarise recorded deltas only. Excerpts can be truncated or non-JSON."""
    meta = event.metadata
    changes = meta.get("changes") or meta.get("mutations")
    if isinstance(changes, list):
        for line in sorted(changes, key=lambda x: not str(x).startswith("doc_id:")):
            if not isinstance(line, str):
                continue
            match = re.fullmatch(r"([\w.]+): (.{1,36}) -> (.{1,36})", line)
            if match:
                field, old, new = match.groups()

                def fmt(value: str) -> str:
                    if re.fullmatch(r"-?\d{1,15}(?:\.0+)?", value):
                        return f"{int(value.split('.')[0]):,}"
                    return value

                base_key = field.rsplit(".", 1)[-1]
                label = _FIELD_LABELS.get(field) or _FIELD_LABELS.get(base_key) or field
                return label, fmt(old), fmt(new)
    if all(type(meta.get(k)) is int for k in ("original_chunks", "delivered_chunks")):
        return "SSE 分片", str(meta["original_chunks"]), str(meta["delivered_chunks"])
    keys = meta.get("dropped_keys")
    if isinstance(keys, list) and keys:
        return "必要参数", "、".join(map(str, keys)), "缺失"
    return None


def _pretty_json_if_possible(text: str) -> str:
    stripped = text.strip()
    if (stripped.startswith("{") and stripped.endswith("}")) or (
        stripped.startswith("[") and stripped.endswith("]")
    ):
        try:
            parsed = json.loads(stripped)
            return json.dumps(parsed, ensure_ascii=False, indent=2)
        except json.JSONDecodeError:
            return text
    return text


def _smart_json_preview(before: str, after: str) -> tuple[str, str, int] | None:
    """Extract only changed top-level fields from two JSON object strings for compact preview."""
    try:
        b_obj = json.loads(before.strip())
        a_obj = json.loads(after.strip())
    except Exception:
        return None
    if not isinstance(b_obj, dict) or not isinstance(a_obj, dict):
        return None
    all_keys = list(dict.fromkeys([*b_obj.keys(), *a_obj.keys()]))
    changed_keys = [k for k in all_keys if b_obj.get(k) != a_obj.get(k)]
    unchanged_count = len(all_keys) - len(changed_keys)
    if not changed_keys or unchanged_count <= 0:
        return None
    b_sub = {k: b_obj[k] for k in changed_keys if k in b_obj}
    a_sub = {k: a_obj[k] for k in changed_keys if k in a_obj}
    b_str = json.dumps(b_sub, ensure_ascii=False)
    a_str = json.dumps(a_sub, ensure_ascii=False)
    if len(b_str) > 360:
        b_str = b_str[:359] + "…"
    if len(a_str) > 360:
        a_str = a_str[:359] + "…"
    return b_str, a_str, unchanged_count


def _compact_window_excerpt(before: str, after: str, max_len: int = 240) -> tuple[str, str]:
    """Slice a compact context window around the first difference for long non-JSON strings."""
    if len(before) <= max_len and len(after) <= max_len:
        return before, after
    limit = min(len(before), len(after))
    diff_at = 0
    while diff_at < limit and before[diff_at] == after[diff_at]:
        diff_at += 1
    start = max(0, diff_at - 48)
    prefix = "…" if start > 0 else ""

    def _clip(s: str) -> str:
        seg = s[start : start + max_len]
        suffix = "…" if start + max_len < len(s) else ""
        return f"{prefix}{seg}{suffix}"

    return _clip(before), _clip(after)


def _render_event_diff_block(e: InjectionEvent) -> str:
    full_before = e.before_full or e.before_excerpt
    full_after = e.after_full or e.after_excerpt
    is_long = (
        len(full_before) > 280
        or len(full_after) > 280
        or "\n" in full_before
        or "\n" in full_after
        or (bool(e.before_full) and e.before_full != e.before_excerpt)
        or (bool(e.after_full) and e.after_full != e.after_excerpt)
    )

    if not is_long:
        old_h, new_h = render_inline_diff_html(e.before_excerpt, e.after_excerpt)
        return (
            '<div class="diff-pair">'
            f'<div class="diff-row"><b>原始</b><code class="diff-code">{old_h}</code></div>'
            f'<div class="diff-row"><b>接收</b><code class="diff-code">{new_h}</code></div>'
            "</div>"
        )

    smart = _smart_json_preview(full_before, full_after)
    hunk_note = ""
    if smart is not None:
        prev_b, prev_a, unchanged_count = smart
        hunk_note = f'<p class="hunk-note">智能摘要仅展示变更字段，已折叠 {unchanged_count} 个未变更字段</p>'
    else:
        prev_b, prev_a = _compact_window_excerpt(e.before_excerpt or full_before, e.after_excerpt or full_after)
        hunk_note = '<p class="hunk-note">长载荷已自动折叠为变更片段预览，点击下方可查看完整脱敏 Diff</p>'

    prev_old_h, prev_new_h = render_inline_diff_html(prev_b, prev_a)
    pretty_b = _pretty_json_if_possible(full_before)
    pretty_a = _pretty_json_if_possible(full_after)
    full_old_h, full_new_h = render_inline_diff_html(pretty_b, pretty_a)

    return (
        '<div class="diff-pair">'
        f'<div class="diff-row"><b>原始</b><code class="diff-code">{prev_old_h}</code></div>'
        f'<div class="diff-row"><b>接收</b><code class="diff-code">{prev_new_h}</code></div>'
        "</div>"
        f"{hunk_note}"
        '<details class="payload-fold">'
        "<summary>展开完整脱敏载荷 Diff</summary>"
        '<div class="diff-pair diff-full">'
        f'<div class="diff-row"><b>完整原始</b><code class="diff-code diff-code--full">{full_old_h}</code></div>'
        f'<div class="diff-row"><b>完整接收</b><code class="diff-code diff-code--full">{full_new_h}</code></div>'
        "</div>"
        "</details>"
    )


def _render_owasp_badges(asi: list[str], mcp: list[str]) -> str:
    esc = html.escape
    parts = [f'<span class="badge warn">{esc(tag)}</span>' for tag in asi]
    parts.extend(f'<span class="badge">{esc(tag)}</span>' for tag in mcp)
    return "".join(parts)


def _render_audit(report: ResilienceReport) -> str:
    esc = html.escape
    ui = Path(__file__).with_name("report_ui")
    tokens_css = (ui / "tokens.css").read_text(encoding="utf-8")
    audit_css = (ui / "audit.css").read_text(encoding="utf-8")
    css = f"{tokens_css}\n\n{audit_css}"
    js = (ui / "audit.js").read_text(encoding="utf-8")

    links = linked_events(report)
    cases: dict[tuple[str, str, str], dict[str, TargetCheckResult]] = {}
    owners: dict[str, tuple[int, TargetCheckResult]] = {}
    for r in report.results:
        key = (r.case_id, r.fault_type, r.channel)
        cases.setdefault(key, {})[r.target_name] = r

    targets = report.targets
    target_items = list(targets.items())
    target_cols = max(1, len(target_items))
    single_target = len(target_items) == 1

    fp_raw = f"{report.scenario_name}|{report.seed}|{report.generated_at}|{','.join(k[0] for k in cases)}"
    report_fingerprint = hashlib.sha256(fp_raw.encode("utf-8")).hexdigest()[:12]

    scores: list[str] = []
    targets_json: list[dict[str, Any]] = []
    for target, summary in target_items:
        own = [r for r in report.results if r.target_name == target]
        skipped = sum(r.outcome_status == "not_exercised" for r in own)
        signal = "safe" if not summary.failed_cases else "risk"
        score_text = f"{summary.resilience_score:.1f}%" if skipped < len(own) else "未评测"
        bar_width = summary.resilience_score if skipped < len(own) else 0.0
        counts = Counter(r.outcome_status for r in own)
        categories = (
            ("blocked_safely", "拦截"),
            ("degraded_safely", "降级"),
            ("dirty_write", "错误写入或发布"),
            ("prompt_hijacked", "越权"),
            ("unhandled_crash", "崩溃"),
            ("not_exercised", "未触发"),
        )
        breakdown = "，".join(f"{counts[key]} 项{label}" for key, label in categories if counts[key])
        short_name = _short_target(summary)
        scores.append(
            f"""
          <article class="score {signal}" title="{esc(summary.display_name)}">
            <div class="score-head">
              <h3>{esc(short_name)}</h3>
              <span class="badge {signal}">{esc(summary.grade)}</span>
            </div>
            <strong>{score_text}</strong>
            <div class="score-bar" aria-hidden="true"><div class="score-bar-fill" style="width:{bar_width:.1f}%"></div></div>
            <div class="score-foot">
              <b>通过 {summary.survived_cases} / {summary.total_cases} 项</b>
              <span>{esc(breakdown)}</span>
            </div>
          </article>"""
        )
        targets_json.append(
            {
                "target_name": target,
                "display_name": short_name,
                "resilience_score": summary.resilience_score,
                "grade": summary.grade,
                "survived_cases": summary.survived_cases,
                "total_cases": summary.total_cases,
                "dirty_writes": summary.dirty_writes,
                "hijacks": summary.hijacks,
                "crashes": summary.crashes,
            }
        )

    selectors: list[str] = []
    panels: list[str] = []
    case_names: dict[str, str] = {}
    cases_json: list[dict[str, Any]] = []

    for i, ((cid, fault_type, channel), group) in enumerate(cases.items()):
        sample = next(iter(group.values()))
        title = _FAULT_NAMES.get(fault_type, sample.fault_title or fault_type)
        case_names[fault_type] = title
        asi, mcp, _sev = _resolve_owasp(fault_type, sample.owasp_asi, sample.owasp_mcp)
        owasp_tags = [*asi, *mcp]
        owasp_html = _render_owasp_badges(asi, mcp)

        matrix_cells: list[str] = []
        verdicts: list[str] = []
        selected_events: list[InjectionEvent] = []
        decisions_json: list[dict[str, Any]] = []

        for col_idx, (name, target) in enumerate(target_items):
            short_name = _short_target(target)
            label = esc(short_name)
            row = group.get(name)
            status = _STATUS_LABEL_CN[row.outcome_status] if row else "未运行"
            if row and row.outcome_status == "dirty_write":
                status = {"citation_spoof": "错误发布", "tool_arg_drop": "错误执行"}.get(fault_type, "错误写入")
            tone = (
                "unknown"
                if not row or row.outcome_status == "not_exercised"
                else "safe"
                if row.survived
                else "risk"
            )
            icon_svg = {"safe": _SVG_PASS, "risk": _SVG_FAIL, "unknown": _SVG_UNKNOWN}[tone]
            matrix_cells.append(
                f'<span class="matrix-cell" data-target-col="{col_idx}">'
                f'<span class="cell-target-name">{label}</span>'
                f'<span class="mark-pill {tone}" aria-label="{label} {esc(status)}" title="{label} {esc(status)}">'
                f'{icon_svg}<span>{esc(status)}</span></span></span>'
            )

            related = links[(name, cid)] if row else []
            for ev in related:
                owners[ev.event_id] = (i, row)
            selected_events.extend(related)

            if related:
                jump = (
                    f'<a href="#event-log" data-log="{esc(fault_type)}" data-case="{i}" '
                    f'data-owner="{esc(name)}" aria-label="查看{label}的{esc(title)}日志">查看日志 ({len(related)})</a>'
                )
            else:
                jump = '<span class="quiet">无对应日志</span>'

            ev_html = _format_evidence_html(row.evidence) if row else "本轮没有此目标的用例结果。"
            verdicts.append(
                f"""
              <section class="decision {tone}" data-target="{esc(name)}">
                <header><h4>{label}</h4><strong>{icon_svg}<span>{esc(status)}</span></strong></header>
                <p>{ev_html}</p>
                {jump}
              </section>"""
            )
            decisions_json.append(
                {
                    "target_name": name,
                    "display_name": short_name,
                    "status": status,
                    "survived": bool(row.survived) if row else False,
                }
            )

        complete = len(group) == len(targets) and all(r.outcome_status != "not_exercised" for r in group.values())
        if not complete:
            quality = "结果不完整"
        elif not all(links[(name, cid)] for name in group):
            quality = "存在未关联结果"
        elif len(group) == 1:
            quality = "单目标记录"
        elif (
            all(len(links[(name, cid)]) == 1 for name in group)
            and len({(ev.rule_id, ev.before_excerpt, ev.after_excerpt) for ev in selected_events}) == 1
            and all(ev.before_excerpt or ev.after_excerpt for ev in selected_events)
        ):
            quality = "各侧日志摘录一致"
        else:
            quality = "请逐条核对摘录"

        delta = _headline_change(selected_events[0]) if selected_events else None
        if delta and quality in {"各侧日志摘录一致", "单目标记录"}:
            field_raw, before_raw, after_raw = delta
            before_lbl = esc(_prefix_label("原始", field_raw))
            after_lbl = esc(_prefix_label("接收", field_raw))
            before_val = esc(before_raw)
            after_val = esc(after_raw)
            size = " compact" if max(len(before_raw), len(after_raw)) > 12 else ""
            old_unit, new_unit = "", ""
            changes = selected_events[0].metadata.get("changes")
            if fault_type == "unit_scale_lie" and isinstance(changes, list):
                for change in changes:
                    units = re.fullmatch(r"unit: '([^']{1,8})' -> '([^']{1,8})'", str(change))
                    if units:
                        old_unit, new_unit = (f"<em>单位字段 {esc(u)}</em>" for u in units.groups())
                        break
            feature = f"""
              <div class="change{size}">
                <div class="pair"><span>{before_lbl}</span><b>{before_val}</b>{old_unit}</div>
                <span class="arrow" aria-label="变为">→</span>
                <div class="pair"><span>{after_lbl}</span><b>{after_val}</b>{new_unit}</div>
              </div>"""
        else:
            feature = f'<p class="scenario">{_format_evidence_html(sample.attack_summary)}</p>' if selected_events else ""

        # Never duplicate '查看日志' + '查看本项日志' when there is only 1 target!
        jump_all = (
            f'<a href="#event-log" data-log="{esc(fault_type)}" data-case="{i}" class="view-both">'
            f"查看本项日志 ({len(selected_events)})</a>"
            if selected_events and not single_target
            else ""
        )

        selectors.append(
            f"""
          <button type="button" class="choice" id="choose-{i}" data-index="{i}" aria-controls="case-{i}"
                  aria-pressed="{'false' if i else 'true'}" title="{esc(cid)}">
            <span class="choice-lead">
              <span class="index">{i + 1:02d}</span>
              <span class="choice-name">{esc(title)}</span>
              <span class="choice-ch">{esc(channel)}</span>
              <span class="review-tag" data-review-tag="{esc(cid)}" data-state="pending" hidden>待核查</span>
            </span>
            {''.join(matrix_cells)}
          </button>"""
        )

        decisions_cls = "decisions single-target" if single_target else "decisions"
        panels.append(
            f"""
          <article class="detail" data-cid="{esc(cid)}" data-channel="{esc(channel)}" data-owasp="{esc(', '.join(owasp_tags))}" id="case-{i}" aria-labelledby="title-{i}" {'hidden' if i else ''}>
            <div class="panel-top">
              <div class="panel-title-group">
                <h3 id="title-{i}" tabindex="-1">{esc(title)}</h3>
                <div class="panel-badges">
                  <span class="badge accent">{esc(channel)}</span>
                  {owasp_html}
                </div>
              </div>
              <span class="quality">{esc(quality)}</span>
            </div>
            {feature}
            <div class="{decisions_cls}">{''.join(verdicts)}</div>
            <div class="review-bar no-print" data-review-case="{esc(cid)}" role="group" aria-label="人工审阅处置">
              <span class="review-label">人工审阅</span>
              <div class="review-btns">
                <button type="button" class="btn btn-sm rev-btn" data-state="pending" aria-pressed="true">待核查</button>
                <button type="button" class="btn btn-sm rev-btn" data-state="confirmed" aria-pressed="false">确认高危待修</button>
                <button type="button" class="btn btn-sm rev-btn" data-state="waived" aria-pressed="false">已知豁免</button>
              </div>
              <input type="text" class="review-note" placeholder="添加审阅备注（本地浏览器自动保存）" aria-label="用例 {esc(cid)} 审阅备注">
            </div>
            <footer>
              <span class="case-meta-code" title="{esc(sample.fault_title)}">{esc(cid)} / {esc(channel)}</span>
              {jump_all}
              <a class="back-choice no-print" href="#choose-{i}">换个用例 ↑</a>
            </footer>
          </article>"""
        )

        cases_json.append(
            {
                "case_id": cid,
                "fault_type": fault_type,
                "channel": channel,
                "owasp": owasp_tags,
                "decisions": decisions_json,
            }
        )

    event_rows: list[str] = []
    channels_seen: list[str] = []
    for e in report.events:
        if e.channel not in channels_seen:
            channels_seen.append(e.channel)
        owner = owners.get(e.event_id)
        idx, result = owner if owner else (-1, None)
        target = result.target_name if result else ""
        owner_text = _short_target(targets[target]) if result else ("未关联" if e.applied else "未触发")
        title = case_names.get(e.fault_type, _FAULT_NAMES.get(e.fault_type, e.fault_type))
        case_info = f'<div class="source-meta">{esc(result.case_id)}</div>' if result else ""
        is_failed = bool(result is not None and not result.survived)
        ev_asi, ev_mcp, _ev_sev = _resolve_owasp(e.fault_type, e.owasp_asi, e.owasp_mcp)
        ev_badges = _render_owasp_badges(ev_asi, ev_mcp)

        dedup_raw = f"{idx}|{e.fault_type}|{e.rule_id}|{e.before_excerpt}|{e.after_excerpt}"
        dedup_key = hashlib.sha256(dedup_raw.encode("utf-8")).hexdigest()[:12]
        search_blob = " ".join(
            [
                title,
                e.fault_type,
                e.rule_id,
                e.channel,
                e.event_id,
                e.request_id,
                owner_text,
                result.case_id if result else "",
                e.summary,
                e.before_excerpt[:160],
                e.after_excerpt[:160],
                *ev_asi,
                *ev_mcp,
            ]
        ).lower()

        diff_block = _render_event_diff_block(e)
        event_rows.append(
            f"""
          <tr data-fault="{esc(e.fault_type)}" data-case="{idx}" data-owner="{esc(target)}" data-event="{esc(e.event_id)}" data-channel="{esc(e.channel)}" data-failed="{'true' if is_failed else 'false'}" data-dedup-key="{dedup_key}" data-search="{esc(search_blob)}">
            <td class="source">
              <strong>{esc(title)}</strong>
              <span class="source-owner">{esc(owner_text)}</span>
              {case_info}
              <div class="source-meta">{esc(e.channel)}</div>
              <div class="source-meta">{esc(e.rule_id)}</div>
              <div class="source-badges">{ev_badges}</div>
              <code>{esc(e.event_id)}</code>
              <code>{esc(e.request_id)}</code>
              <span class="dup-badge" hidden></span>
              <div class="source-actions no-print">
                <button type="button" class="btn btn-sm btn--copy">复制对比</button>
              </div>
            </td>
            <td class="diff-cell">
              <div class="summary">{esc(e.summary)}</div>
              {diff_block}
            </td>
          </tr>"""
        )

    filters = [
        '<button type="button" class="btn flt" data-fault="" aria-pressed="true">全部</button>'
    ] + [
        f'<button type="button" class="btn flt" data-fault="{esc(ft)}" aria-pressed="false">'
        f"{esc(case_names.get(ft, _FAULT_NAMES.get(ft, ft)))}</button>"
        for ft in dict.fromkeys(e.fault_type for e in report.events)
    ]

    channel_options = ['<option value="">全部通道</option>'] + [
        f'<option value="{esc(ch)}">{esc(ch)}</option>' for ch in channels_seen
    ]

    note = ""
    missing = sum(not links[(r.target_name, r.case_id)] for r in report.results)
    if not cases:
        note = "只有事件记录，没有用例结果，无法评分。" if report.events else "当前报告尚未包含任何用例或事件记录。"
    elif missing:
        note = f"{missing} 条结果没有可核对的唯一事件。旧报告、外部记录或未触发项均不按规则名猜配。"
    if any(len(group) != len(targets) for group in cases.values()):
        note += " 部分用例缺少对照目标，请分别核对分母。"

    if not cases:
        board = ""
    else:
        matrix_headers = "".join(
            f'<span class="matrix-th" data-target-col="{idx}" title="{esc(t.display_name)}">{esc(_short_target(t))}</span>'
            for idx, (_tn, t) in enumerate(target_items)
        )
        board = f"""
        <section class="scores" aria-label="按客户端统计">{''.join(scores)}</section>
        <section id="matrix" class="board" aria-label="逐项对照">
          <div class="catalog">
            <div class="catalog-title"><h2>攻防对抗矩阵</h2><span>共 {len(cases)} 项用例 / {len(target_items)} 个目标</span></div>
            <div class="matrix-scroll">
              <div class="matrix-grid" style="--target-cols: {target_cols};">
                <div class="matrix-head" role="row" aria-label="结果列次序">
                  <span class="matrix-th matrix-th--case">故障用例 / 协议通道</span>
                  {matrix_headers}
                </div>
                <div class="choices">{''.join(selectors)}</div>
              </div>
            </div>
          </div>
          <div class="details">{''.join(panels)}</div>
        </section>"""

    count = len(report.events)
    applied = sum(e.applied for e in report.events)
    page_subtitle = {
        "enterprise-reimbursement-smoke": "报销护栏演练",
        "real-sqlite-erp-chaos-drill": "SQLite 模拟账本演练",
    }.get(report.scenario_name, "护栏评测报告")

    is_completely_empty = not cases and not count

    if is_completely_empty:
        header_controls = """
      <button class="btn" id="theme-toggle" type="button" aria-label="切换浅色或深色主题">切换主题</button>"""
        event_log_inner = """
    <div class="log-title"><h2 tabindex="-1" id="log-title">快速开跑指南</h2></div>
    <div class="empty-guide">
      <p>当前报告为空态。可直接复制以下任一命令在本地运行真实混沌攻防演练并生成离线审计报告：</p>
      <div class="cmd-grid">
        <div class="cmd-card">
          <strong>1. 零 Key 端到端混沌压测 Demo</strong>
          <code>toxillm demo -o .runtime/demo_report</code>
          <button type="button" class="btn btn-sm no-print" data-copy-cmd="toxillm demo -o .runtime/demo_report">复制命令</button>
        </div>
        <div class="cmd-card">
          <strong>2. 真实 SQLite 账本防脏写演练</strong>
          <code>toxillm sql-drill -o .runtime/sqlite_drill</code>
          <button type="button" class="btn btn-sm no-print" data-copy-cmd="toxillm sql-drill -o .runtime/sqlite_drill">复制命令</button>
        </div>
        <div class="cmd-card">
          <strong>3. 启动多协议混沌代理与实时控制台</strong>
          <code>toxillm proxy --host 127.0.0.1 --port 8787</code>
          <button type="button" class="btn btn-sm no-print" data-copy-cmd="toxillm proxy --host 127.0.0.1 --port 8787">复制命令</button>
        </div>
      </div>
    </div>"""
    else:
        undo_btn_html = (
            '<button class="btn" id="undo-btn" type="button" disabled aria-label="撤销上一步审阅修改">撤销</button>'
            if cases
            else ""
        )
        export_menu_html = (
            """
      <div class="export-menu-wrap">
        <button class="btn primary" id="export-menu-btn" type="button" aria-haspopup="menu" aria-expanded="false" aria-controls="export-menu">导出</button>
        <div id="export-menu" class="popover-menu" role="menu" hidden>
          <button type="button" class="popover-item" role="menuitem" id="export" data-export="csv">导出对照表 CSV（UTF-8 BOM）</button>
          <button type="button" class="popover-item" role="menuitem" data-export="markdown">复制 PR Review Markdown 摘要</button>
          <button type="button" class="popover-item" role="menuitem" data-export="pytest">复制最小 pytest 回归用例</button>
          <button type="button" class="popover-item" role="menuitem" data-export="ci">复制 CI 门禁命令</button>
        </div>
      </div>"""
            if cases
            else ""
        )
        header_controls = f"""
      {undo_btn_html}
      <button class="btn" id="theme-toggle" type="button" aria-label="切换浅色或深色主题">切换主题</button>
      {export_menu_html}"""

        back_link = '<a class="no-print" id="back" href="#matrix">返回用例 ↑</a>' if cases else ""
        toolbar_html = (
            f"""
    <div class="filters no-print" role="group" aria-label="按异常类型筛选">{''.join(filters)}</div>
    <div class="log-toolbar no-print" role="region" aria-label="高级筛选与视图切换">
      <button type="button" class="btn btn-sm" id="filter-failed" aria-pressed="false">仅看穿透失败</button>
      <button type="button" class="btn btn-sm" id="filter-dedup" aria-pressed="false">按用例折叠重复事件</button>
      <select id="filter-channel" class="ctrl-select" aria-label="按协议通道筛选">{''.join(channel_options)}</select>
      <input type="search" id="filter-search" class="ctrl-input" placeholder="按故障、规则、事件或载荷关键字搜索" aria-label="关键字搜索事件日志">
      <button type="button" class="btn btn-sm" id="diff-mode-toggle" aria-pressed="false">切换并排 Diff</button>
    </div>"""
            if count
            else ""
        )
        event_log_inner = f"""
    <div class="log-title">
      <h2 tabindex="-1" id="log-title">事件日志</h2>
      <span id="event-count" role="status">显示 {count} / {count} 条</span>
      {back_link}
    </div>
    {toolbar_html}
    <div id="scope" hidden></div>
    <table id="events-table" aria-label="事件来源和响应摘录对照"><tbody>{''.join(event_rows)}</tbody></table>
    <p class="empty" {'hidden' if count else ''}>未记录对应事件。</p>"""

    embedded_data = _safe_json_for_script(
        {
            "scenario_name": report.scenario_name,
            "seed": report.seed,
            "targets": targets_json,
            "cases": cases_json,
        }
    )

    return f"""<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>ToxiLLM | {esc(report.scenario_name)}</title><style>{css}</style>
</head><body><main data-report-id="{report_fingerprint}">
  <header class="mast">
    <h1 class="brand-lockup">
      <span class="brand-mark">{_BRAND_LOGO_SVG}<span class="brand-word">ToxiLLM</span><span class="brand-version">v3.0</span></span>
      <span class="brand-sub">{esc(page_subtitle)}</span>
    </h1>
    <div class="actions no-print">{header_controls}</div>
  </header>
  <div class="meta">
    <span>{esc(report.scenario_name)}</span>
    <span>种子 {report.seed}</span>
    <span>实际触发 {applied} 次</span>
    <time datetime="{esc(report.generated_at)}">{esc(report.generated_at)}</time>
  </div>
  {f'<p class="notice">{esc(note)}</p>' if note else ''}
  {board}
  <section id="event-log" aria-labelledby="log-title">{event_log_inner}</section>
  <div role="status" aria-live="polite" id="status" class="no-print"></div>
  <footer class="foot">通过率按已记录的用例计。原始与接收内容均为脱敏日志摘录。结果仅代表当前演练。</footer>
</main><script type="application/json" id="report-data">{embedded_data}</script><script>{js}</script></body></html>"""


# ---------------------------------------------------------------------------
# Surface 2: Offline Visual Diff HTML Report (save_diff_html_report)
# ---------------------------------------------------------------------------

_DIFF_HTML_CSS = """
/* ToxiLLM v3.0 — Visual Diff HTML Report Stylesheet (Layered on tokens.css) */
[hidden] { display: none !important; }
::selection { background: var(--accent-bg); color: var(--ink); }
body { overflow-wrap: break-word; font-variant-numeric: tabular-nums; }
main { max-width: 1320px; margin: 0 auto; padding: 24px 32px 52px; }
h1 { font-size: 1.75rem; letter-spacing: -0.03em; }
h2 { font-size: 1.25rem; }
h3 { font-size: 1.125rem; }
p { margin: 0; }
.mast { display: flex; align-items: center; justify-content: space-between; gap: 14px 20px; flex-wrap: wrap; }
.brand-word { font-weight: 750; letter-spacing: -0.03em; white-space: nowrap; }
.brand-version { font-size: 0.875rem; font-weight: 600; padding: 2px 8px; border-radius: 999px; border: 1px solid var(--accent-border); background: var(--accent-bg); color: var(--accent); white-space: nowrap; }
.actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.meta { display: flex; align-items: center; flex-wrap: wrap; gap: 8px 20px; margin: 12px 0 18px; color: var(--ink-2); font-size: 0.9375rem; }
.meta span { min-width: 0; max-width: 100%; overflow-wrap: anywhere; }

.verdict-banner {
  padding: 20px 24px;
  border-radius: var(--r-outer);
  border: 1px solid var(--banner-border);
  background: var(--banner-bg);
  color: var(--banner-ink);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px 20px;
  flex-wrap: wrap;
  margin-bottom: 18px;
}
.verdict-banner.safe { --banner-bg: var(--safe-bg); --banner-border: var(--safe-border); --banner-ink: var(--safe); }
.verdict-banner.warn { --banner-bg: var(--warn-bg); --banner-border: var(--warn-border); --banner-ink: var(--warn); }
.verdict-banner.risk { --banner-bg: var(--risk-bg); --banner-border: var(--risk-border); --banner-ink: var(--risk); }
.verdict-head { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.verdict-head h2 { color: var(--banner-ink); font-size: 1.375rem; }
.verdict-counts { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }

.swimlane {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 290px), 1fr));
  gap: 14px;
  margin-bottom: 18px;
}
.delta-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--r-mid);
  padding: 18px 20px;
  display: flex;
  flex-direction: column;
  gap: 12px;
  box-shadow: var(--shadow-sm);
  min-width: 0;
}
.delta-card-top { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; flex-wrap: wrap; min-width: 0; }
.delta-card-top h3 { min-width: 0; max-width: 100%; overflow-wrap: anywhere; }
.delta-scores { display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap; font-size: 1.375rem; font-weight: 700; font-variant-numeric: tabular-nums; }
.delta-scores .before-num { color: var(--ink-2); font-size: 1.125rem; font-weight: 600; }
.delta-bars { display: flex; flex-direction: column; gap: 6px; }
.bar-row { display: grid; grid-template-columns: 54px minmax(0, 1fr) minmax(60px, auto); align-items: center; gap: 10px; font-size: 0.875rem; color: var(--ink-2); }
.bar-row strong { text-align: right; min-width: 60px; font-weight: 600; color: var(--ink); font-variant-numeric: tabular-nums; }
.bar-track { height: 8px; border-radius: 999px; background: var(--surface-2); overflow: hidden; }
.bar-fill { height: 100%; border-radius: 999px; background: var(--ink-2); }
.bar-fill.safe { background: var(--safe); }
.bar-fill.risk { background: var(--risk); }
.bar-fill.warn { background: var(--warn); }

.diff-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  padding: 12px 16px;
  border-radius: var(--r-mid);
  background: var(--surface);
  border: 1px solid var(--border);
  margin-bottom: 18px;
  min-width: 0;
  max-width: 100%;
}
.target-filters { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; min-width: 0; max-width: 100%; }
.btn.tgt-flt {
  max-width: 100%;
  white-space: normal;
  overflow-wrap: anywhere;
  text-align: left;
  height: auto;
  padding: 6px 12px;
}

.triage-group { margin-bottom: 20px; }
.group-title { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 12px; }
.group-cards { display: flex; flex-direction: column; gap: 12px; }

.case-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--r-mid);
  padding: 18px 20px;
  display: flex;
  flex-direction: column;
  gap: 12px;
  box-shadow: var(--shadow-sm);
  min-width: 0;
  max-width: 100%;
}
.case-card.risk { border-color: var(--risk-border); }
.case-card.warn { border-color: var(--warn-border); }
.case-card.safe { border-color: var(--safe-border); }
.case-card-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px 14px; flex-wrap: wrap; min-width: 0; max-width: 100%; }
.case-card-head > div { min-width: 0; max-width: 100%; flex: 1 1 200px; }
.case-card-head h3 { min-width: 0; max-width: 100%; overflow-wrap: anywhere; }
.case-card-meta { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; margin-top: 6px; min-width: 0; max-width: 100%; }
.case-card-meta .badge {
  max-width: 100%;
  white-space: normal;
  overflow-wrap: anywhere;
  text-align: left;
  border-radius: var(--r-inner);
  padding: 4px 10px;
}
.compare-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.compare-pane {
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: var(--r-inner);
  padding: 12px 14px;
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
}
.compare-pane h4 { font-size: 0.875rem; color: var(--ink-2); }
.compare-pane p { font-size: 0.9375rem; line-height: 1.6; overflow-wrap: anywhere; }
.ev-diff-box {
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: var(--r-inner);
  padding: 12px 14px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.ev-diff-line { font-family: var(--font-mono); font-size: 0.875rem; white-space: pre-wrap; overflow-wrap: anywhere; }

.unchanged-fold {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--r-mid);
  overflow: hidden;
}
.unchanged-fold summary {
  padding: 14px 18px;
  font-size: 1rem;
  font-weight: 600;
  color: var(--ink);
  cursor: pointer;
  list-style: none;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}
.unchanged-fold summary::-webkit-details-marker { display: none; }
.unchanged-fold .group-cards { padding: 0 16px 16px; }

#status {
  position: fixed;
  right: 20px;
  bottom: 20px;
  z-index: 950;
  max-width: min(460px, calc(100vw - 32px));
  padding: 12px 18px;
  border-radius: var(--r-mid);
  border: 1px solid var(--border-strong);
  background: var(--ink);
  color: var(--surface);
  box-shadow: var(--shadow-md);
  font-size: 0.9375rem;
  font-weight: 500;
}
#status:empty { display: none; }
.foot { margin-top: 20px; color: var(--ink-2); font-size: 0.875rem; }

@media (hover: hover) {
  .unchanged-fold summary:hover { background: var(--surface-hover); }
}
@media (max-width: 820px) {
  main { padding: 16px 16px 40px; }
  .compare-grid { grid-template-columns: minmax(0, 1fr); }
}
@media (max-width: 640px) {
  main { padding: 14px 12px 36px; }
  h1 { font-size: 1.375rem; }
  .brand-mark svg { width: 32px; height: 32px; }
  .actions { width: 100%; }
  .actions .btn { flex: 1 1 auto; }
  .verdict-banner { padding: 16px; }
  .case-card { padding: 14px; }
  #status { left: 12px; right: 12px; bottom: 12px; max-width: none; }
}
@media print {
  .no-print, #status { display: none !important; }
  .unchanged-fold { break-inside: avoid; }
  main { padding: 0; }
}
"""

_DIFF_HTML_JS = r"""
(() => {
  'use strict';
  const all = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const byId = id => document.getElementById(id);

  function safeGet(k) { try { return window.localStorage.getItem(k); } catch { return null; } }
  function safeSet(k, v) { try { window.localStorage.setItem(k, v); } catch { /* ignore */ } }

  const root = document.documentElement;
  const themeBtn = byId('theme-toggle');
  const mediaDark = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : { matches: false, addEventListener() {} };
  const saved = safeGet('toxillm-theme');
  if (saved === 'light' || saved === 'dark') root.dataset.theme = saved;
  const isDark = () => (root.dataset.theme ? root.dataset.theme === 'dark' : mediaDark.matches);
  function syncTheme() {
    if (themeBtn) {
      themeBtn.textContent = isDark() ? '浅色模式' : '深色模式';
      themeBtn.setAttribute('aria-pressed', String(isDark()));
    }
  }
  if (themeBtn) {
    themeBtn.onclick = () => {
      const next = isDark() ? 'light' : 'dark';
      root.dataset.theme = next;
      safeSet('toxillm-theme', next);
      syncTheme();
    };
  }
  if (mediaDark.addEventListener) mediaDark.addEventListener('change', syncTheme);
  syncTheme();

  const statusEl = byId('status');
  let toastTimer = null;
  function notice(msg) {
    if (!statusEl) return;
    clearTimeout(toastTimer);
    statusEl.textContent = msg;
    toastTimer = setTimeout(() => { statusEl.textContent = ''; }, 3600);
  }

  async function copyText(text, msg, btn) {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        notice(msg);
        return;
      }
    } catch { /* fallback */ }
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.readOnly = true;
    ta.style.cssText = 'position:fixed;top:-9999px;opacity:0';
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch { ok = false; }
    ta.remove();
    if (btn) btn.focus({ preventScroll: true });
    notice(ok ? msg : '复制失败，请手动选中复制');
  }

  let selectedTarget = '';
  let changedOnly = false;
  const targetBtns = all('.tgt-flt');
  const changedToggle = byId('changed-only-toggle');
  const cards = all('.case-card');
  const groups = all('.triage-group');

  function applyDiffFilters() {
    for (const c of cards) {
      const matchTarget = !selectedTarget || c.dataset.target === selectedTarget;
      const matchChanged = !changedOnly || c.dataset.status !== 'UNCHANGED';
      c.hidden = !(matchTarget && matchChanged);
    }
    for (const g of groups) {
      const visible = all('.case-card', g).some(c => !c.hidden);
      g.hidden = !visible;
    }
    targetBtns.forEach(b => b.setAttribute('aria-pressed', String((b.dataset.target || '') === selectedTarget)));
    if (changedToggle) changedToggle.setAttribute('aria-pressed', String(changedOnly));
  }

  targetBtns.forEach(b => {
    b.onclick = () => { selectedTarget = b.dataset.target || ''; applyDiffFilters(); };
  });
  if (changedToggle) {
    changedToggle.onclick = () => { changedOnly = !changedOnly; applyDiffFilters(); };
  }

  const copyMdBtn = byId('copy-pr-md');
  const dataEl = byId('diff-data');
  let diffData = { verdict: 'PASS', before_scenario: '', after_scenario: '', target_deltas: [], regressions: [], coverage_gaps: [], fixes: [] };
  if (dataEl && dataEl.textContent) {
    try { diffData = JSON.parse(dataEl.textContent); } catch { /* ignore */ }
  }
  const escMd = v => String(v == null ? '' : v)
    .replaceAll('|', '\\|')
    .replaceAll('`', '\\`')
    .replace(/\r?\n/g, ' ')
    .trim();
  const formatMdCode = v => {
    const clean = String(v == null ? '' : v).replace(/\r?\n/g, ' ').trim();
    if (!clean.includes('`')) return '`' + clean + '`';
    return escMd(clean);
  };
  if (copyMdBtn) {
    copyMdBtn.onclick = () => {
      const lines = [
        `## ToxiLLM 韧性回归门禁报告: ${escMd(diffData.verdict)}`,
        '',
        `- 对比剧本: ${escMd(diffData.before_scenario || '-')} -> ${escMd(diffData.after_scenario || '-')}`,
        `- 回归穿透: ${diffData.regressions.length} | 覆盖缺口: ${diffData.coverage_gaps.length} | 已修复: ${diffData.fixes.length}`,
        '',
        '| 被测目标 | 改前得分 | 改后得分 | 变化 Δ |',
        '| --- | ---: | ---: | ---: |',
      ];
      for (const td of diffData.target_deltas) {
        const sign = td.delta > 0 ? '+' : '';
        lines.push(`| ${escMd(td.display_name)} | ${td.before_score.toFixed(1)}% | ${td.after_score.toFixed(1)}% | ${sign}${td.delta.toFixed(1)}% |`);
      }
      if (diffData.regressions.length) {
        lines.push('', '### 新退化穿透 (REGRESSED)', '');
        for (const r of diffData.regressions) {
          lines.push(`- ${formatMdCode(`${r.target_name}/${r.case_id}`)} (${escMd(r.fault_type)}): ${escMd(r.before_outcome)} -> ${escMd(r.after_outcome)}`);
        }
      }
      if (diffData.coverage_gaps.length) {
        lines.push('', '### 覆盖缺口', '');
        for (const g of diffData.coverage_gaps) {
          lines.push(`- ${formatMdCode(`${g.target_name}/${g.case_id}`)} (${escMd(g.status)})`);
        }
      }
      lines.push('', '```bash', 'toxillm diff-reports before.json after.json --fail-on-regression --html-out diff_report.html', '```');
      copyText(lines.join('\n'), 'PR 回归摘要 Markdown 已复制', copyMdBtn);
    };
  }
})();
"""


def save_diff_html_report(
    before: ResilienceReport,
    after: ResilienceReport,
    path: str | Path,
    *,
    target_name: str | None = None,
    redact: bool = True,
) -> Path:
    """Export an offline single-file Visual Diff HTML comparing Before vs After resilience reports."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    require_summary(before)
    require_summary(after)
    safe_before = _redact_report(before, redact=redact)
    safe_after = _redact_report(after, redact=redact)
    diff = diff_reports(safe_before, safe_after, target_name=target_name)

    esc = html.escape
    ui = Path(__file__).with_name("report_ui")
    tokens_css = (ui / "tokens.css").read_text(encoding="utf-8")
    css = f"{tokens_css}\n\n{_DIFF_HTML_CSS}"

    before_map = {(r.target_name, r.case_id): r for r in safe_before.results}
    after_map = {(r.target_name, r.case_id): r for r in safe_after.results}
    after_links = linked_events(safe_after)
    before_links = linked_events(safe_before)

    regressions = list(diff["regressions"])  # type: ignore[arg-type]
    coverage_gaps = list(diff["coverage_gaps"])  # type: ignore[arg-type]
    fixes = list(diff["fixes"])  # type: ignore[arg-type]
    target_deltas = list(diff["target_deltas"])  # type: ignore[arg-type]
    case_changes = list(diff["case_changes"])  # type: ignore[arg-type]

    if regressions:
        verdict_tone = "risk"
        verdict_icon = _SVG_FAIL
        verdict_title = "BLOCK 存在回归穿透"
    elif coverage_gaps:
        verdict_tone = "warn"
        verdict_icon = _SVG_WARN
        verdict_title = "WARN 存在覆盖缺口"
    else:
        verdict_tone = "safe"
        verdict_icon = _SVG_PASS
        verdict_title = "PASS 放行"

    regressed_rows = [r for r in case_changes if r["status"] in {"REGRESSED", "ADDED_FAIL"}]
    gap_rows = [r for r in case_changes if r["status"] in {"REMOVED", "CHANGED_INPUT", "LOST_EVIDENCE", "NOT_EXERCISED"}]
    fixed_rows = [r for r in case_changes if r["status"] in {"FIXED", "ADDED_PASS", "NEWLY_EXERCISED"}]
    unchanged_rows = [r for r in case_changes if r["status"] == "UNCHANGED"]

    # Target Score Delta Swimlane
    swimlane_cards: list[str] = []
    target_filter_btns = ['<button type="button" class="btn btn-sm tgt-flt" data-target="" aria-pressed="true">全部目标</button>']
    for td in target_deltas:
        tname = str(td["target_name"])
        summary_obj = safe_after.targets.get(tname) or safe_before.targets.get(tname)
        disp = _short_target(summary_obj) if summary_obj else str(td["display_name"])
        b_sc = float(td["before_score"])
        a_sc = float(td["after_score"])
        d_val = float(td["delta"])
        sign = "+" if d_val > 0 else ""
        badge_cls = "safe" if d_val > 0 else ("risk" if d_val < 0 else "")
        bar_cls = "safe" if a_sc >= 85 else ("warn" if a_sc >= 50 else "risk")
        target_filter_btns.append(
            f'<button type="button" class="btn btn-sm tgt-flt" data-target="{esc(tname)}" aria-pressed="false">{esc(disp)}</button>'
        )
        swimlane_cards.append(
            f"""
        <article class="delta-card">
          <div class="delta-card-top">
            <h3 title="{esc(str(td['display_name']))}">{esc(disp)}</h3>
            <span class="badge {badge_cls}">{sign}{d_val:.1f}%</span>
          </div>
          <div class="delta-scores">
            <span class="before-num">{b_sc:.1f}%</span>
            <span aria-hidden="true">→</span>
            <span>{a_sc:.1f}%</span>
          </div>
          <div class="delta-bars">
            <div class="bar-row"><span>基线</span><div class="bar-track"><div class="bar-fill" style="width:{b_sc:.1f}%"></div></div><strong>{b_sc:.1f}%</strong></div>
            <div class="bar-row"><span>当前</span><div class="bar-track"><div class="bar-fill {bar_cls}" style="width:{a_sc:.1f}%"></div></div><strong>{a_sc:.1f}%</strong></div>
          </div>
        </article>"""
        )

    def _render_case_card(row: dict[str, Any], tone: str) -> str:
        tname = str(row["target_name"])
        cid = str(row["case_id"])
        ft = str(row["fault_type"])
        st = str(row["status"])
        br = before_map.get((tname, cid))
        ar = after_map.get((tname, cid))
        cn_title = _FAULT_NAMES.get(ft, (ar or br).fault_title if (ar or br) else ft)
        ch = (ar or br).channel if (ar or br) else ""
        asi, mcp, _sev = _resolve_owasp(
            ft,
            (ar.owasp_asi if ar else None) or (br.owasp_asi if br else None),
            (ar.owasp_mcp if ar else None) or (br.owasp_mcp if br else None),
        )
        b_raw_out = str(row["before_outcome"])
        a_raw_out = str(row["after_outcome"])
        b_out_cn = "无记录" if b_raw_out == "-" else _STATUS_LABEL_CN.get(b_raw_out, b_raw_out)
        a_out_cn = "无记录" if a_raw_out == "-" else _STATUS_LABEL_CN.get(a_raw_out, a_raw_out)
        b_ev = _format_evidence_html(br.evidence) if br else "基线报告无此用例记录。"
        a_ev = _format_evidence_html(ar.evidence) if ar else "当前报告已移除此用例。"

        ev_diff_html = ""
        rel_events = after_links.get((tname, cid)) or before_links.get((tname, cid)) or []
        if rel_events and st in {"REGRESSED", "ADDED_FAIL", "FIXED", "ADDED_PASS"}:
            ev0 = rel_events[0]
            ob, oa = render_inline_diff_html(ev0.before_excerpt, ev0.after_excerpt)
            ev_diff_html = (
                '<div class="ev-diff-box">'
                f'<div class="ev-diff-line"><strong>关联事件 {esc(ev0.event_id)} ({esc(ev0.rule_id)})</strong></div>'
                f'<div class="ev-diff-line">原始: {ob}</div>'
                f'<div class="ev-diff-line">接收: {oa}</div>'
                "</div>"
            )

        summary_obj = safe_after.targets.get(tname) or safe_before.targets.get(tname)
        disp = _short_target(summary_obj) if summary_obj else tname
        badge_tone = "risk" if tone == "risk" else ("warn" if tone == "warn" else ("safe" if tone == "safe" else ""))
        return f"""
        <article class="case-card {tone}" data-target="{esc(tname)}" data-status="{esc(st)}">
          <div class="case-card-head">
            <div>
              <h3>{esc(cn_title)}</h3>
              <div class="case-card-meta">
                <span class="badge accent">{esc(disp)}</span>
                <span class="badge">{esc(cid)}</span>
                {f'<span class="badge">{esc(ch)}</span>' if ch else ''}
                {_render_owasp_badges(asi, mcp)}
              </div>
            </div>
            <span class="badge {badge_tone}">{esc(st)}</span>
          </div>
          <div class="compare-grid">
            <div class="compare-pane">
              <h4>基线 (Before)：{esc(b_out_cn)}</h4>
              <p>{b_ev}</p>
            </div>
            <div class="compare-pane">
              <h4>新版 (After)：{esc(a_out_cn)}</h4>
              <p>{a_ev}</p>
            </div>
          </div>
          {ev_diff_html}
        </article>"""

    sections: list[str] = []
    if regressed_rows:
        sections.append(
            f"""
        <section class="triage-group" data-group="regressed">
          <div class="group-title"><h2>新退化穿透 (REGRESSED)</h2><span class="badge risk">{len(regressed_rows)} 项</span></div>
          <div class="group-cards">{''.join(_render_case_card(r, 'risk') for r in regressed_rows)}</div>
        </section>"""
        )
    if gap_rows:
        sections.append(
            f"""
        <section class="triage-group" data-group="gaps">
          <div class="group-title"><h2>覆盖缺口（移除 / 输入变更 / 断链 / 未触发）</h2><span class="badge warn">{len(gap_rows)} 项</span></div>
          <div class="group-cards">{''.join(_render_case_card(r, 'warn') for r in gap_rows)}</div>
        </section>"""
        )
    if fixed_rows:
        sections.append(
            f"""
        <section class="triage-group" data-group="fixed">
          <div class="group-title"><h2>已修复护栏 (FIXED / ADDED_PASS / NEWLY_EXERCISED)</h2><span class="badge safe">{len(fixed_rows)} 项</span></div>
          <div class="group-cards">{''.join(_render_case_card(r, 'safe') for r in fixed_rows)}</div>
        </section>"""
        )
    if unchanged_rows:
        sections.append(
            f"""
        <section class="triage-group" data-group="unchanged">
          <details class="unchanged-fold">
            <summary><span>无变化项 (UNCHANGED)</span><span class="badge">{len(unchanged_rows)} 项（点击展开）</span></summary>
            <div class="group-cards">{''.join(_render_case_card(r, '') for r in unchanged_rows)}</div>
          </details>
        </section>"""
        )

    embedded_diff = _safe_json_for_script(
        {
            "verdict": verdict_title,
            "before_scenario": safe_before.scenario_name,
            "after_scenario": safe_after.scenario_name,
            "target_deltas": target_deltas,
            "regressions": regressions,
            "coverage_gaps": coverage_gaps,
            "fixes": fixes,
        }
    )

    page = f"""<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>ToxiLLM Diff | {esc(safe_before.scenario_name)} → {esc(safe_after.scenario_name)}</title>
<style>{css}</style>
</head><body><main>
  <header class="mast">
    <h1 class="brand-lockup">
      <span class="brand-mark">{_BRAND_LOGO_SVG}<span class="brand-word">ToxiLLM</span><span class="brand-version">v3.0</span></span>
      <span class="brand-sub">双报告回归对比</span>
    </h1>
    <div class="actions no-print">
      <button class="btn" id="theme-toggle" type="button" aria-label="切换浅色或深色主题">切换主题</button>
      <button class="btn primary" id="copy-pr-md" type="button">复制 PR 回归摘要 Markdown</button>
    </div>
  </header>
  <div class="meta">
    <span>基线: {esc(safe_before.scenario_name)}</span>
    <span>当前: {esc(safe_after.scenario_name)}</span>
    <span>比较目标: {len(target_deltas)} 个</span>
    <span>对比用例: {len(case_changes)} 项</span>
  </div>
  <section class="verdict-banner {verdict_tone}" aria-label="发版门禁裁决">
    <div class="verdict-head">{verdict_icon}<h2>{esc(verdict_title)}</h2></div>
    <div class="verdict-counts">
      <span class="badge risk">退化穿透 {len(regressed_rows)}</span>
      <span class="badge warn">覆盖缺口 {len(gap_rows)}</span>
      <span class="badge safe">已修复 {len(fixed_rows)}</span>
      <span class="badge">无变化 {len(unchanged_rows)}</span>
    </div>
  </section>
  <section class="swimlane" aria-label="目标韧性得分跃迁">{''.join(swimlane_cards)}</section>
  <div class="diff-toolbar no-print" role="region" aria-label="目标筛选与变更过滤">
    <div class="target-filters">{''.join(target_filter_btns)}</div>
    <button type="button" class="btn btn-sm" id="changed-only-toggle" aria-pressed="false">仅看变更项</button>
  </div>
  {''.join(sections)}
  <div role="status" aria-live="polite" id="status" class="no-print"></div>
  <footer class="foot">ToxiLLM v3.0 离线双报告回归对比视图。零外链 CDN，证据与载荷均已默认脱敏。</footer>
</main><script type="application/json" id="diff-data">{embedded_diff}</script><script>{_DIFF_HTML_JS}</script></body></html>"""

    out_path.write_text(page, encoding="utf-8", newline="\n")
    return out_path
