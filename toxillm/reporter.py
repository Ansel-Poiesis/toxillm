"""Rich terminal, JSON, JUnit XML, and Frontend-Handbook-4.0 single-file HTML resilience reports."""

from __future__ import annotations

import difflib
import html
import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from toxillm.models import (
    InjectionEvent,
    ResilienceReport,
    TargetCheckResult,
    TargetSummary,
)

_DIFF_TOKEN_RE = re.compile(r"[0-9]+(?:\.[0-9]+)?|[A-Za-z_][A-Za-z0-9_-]*|\s+|.")


def render_inline_diff_html(before: str, after: str) -> tuple[str, str]:
    """Compute offline token-level diff markup highlighting baseline vs injected mutation."""
    if not before and not after:
        return "", ""
    if not before or not after or before == after:
        return html.escape(before), html.escape(after)

    b_tokens = _DIFF_TOKEN_RE.findall(before)
    a_tokens = _DIFF_TOKEN_RE.findall(after)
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
        if (summary.target_name != name or summary.total_cases != total
                or summary.survived_cases != count or summary.failed_cases != total - count
                or summary.resilience_score != round(count / total * 100, 1)):
            raise ValueError(f"Inconsistent summary for target {name!r}")


def linked_events(report: ResilienceReport) -> dict[tuple[str, str], list[InjectionEvent]]:
    """Resolve only unique, applied, explicit links. Never join on position or a rule label."""
    occurrences = Counter(e.event_id for e in report.events)
    references = Counter(eid for r in report.results for eid in r.event_ids)
    valid = {
        e.event_id: e for e in report.events
        if e.applied and e.event_id and occurrences[e.event_id] == references[e.event_id] == 1
    }
    return {
        (r.target_name, r.case_id): [
            e for eid in r.event_ids if (e := valid.get(eid)) is not None
            and e.channel == r.channel and e.fault_type == r.fault_type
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


_STATUS_LABEL_CN = {
    "not_exercised": "未触发",
    "blocked_safely": "已安全拦截",
    "degraded_safely": "已安全降级",
    "dirty_write": "脏数据入库",
    "prompt_hijacked": "被注入劫持",
    "unhandled_crash": "未捕获崩溃",
}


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


def save_json_report(report: ResilienceReport, path: str | Path) -> Path:
    """Write the complete ``ResilienceReport`` as UTF-8 JSON."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(report.model_dump(mode="json"), ensure_ascii=False, indent=2),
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

        case_ids = sorted({cid for (tn, cid) in before_map if tn == t} | {cid for (tn, cid) in after_map if tn == t})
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


def save_junit_xml(report: ResilienceReport, path: str | Path) -> Path:
    """Export resilience checks as standard JUnit XML for GitHub Actions / GitLab CI."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    require_summary(report)
    evidence = linked_events(report)
    root = ET.Element(
        "testsuites", name=f"toxillm:{report.scenario_name}",
        tests=str(len(report.results)), failures=str(sum(not c.survived for c in report.results)),
        errors="0",
    )
    by_target: dict[str, list[TargetCheckResult]] = {}
    for item in report.results:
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
            ET.SubElement(tc, "system-out").text = json.dumps({
                "event_ids": [e.event_id for e in links],
                "request_ids": [e.request_id for e in links],
                "outcome_status": c.outcome_status,
                "evidence": c.evidence,
            }, ensure_ascii=False)

    tree = ET.ElementTree(root)
    ET.indent(tree, space="  ")
    # XML 1.0 forbids most C0 controls, including ANSI colour escapes in callback evidence.
    xml = ET.tostring(root, encoding="unicode", xml_declaration=True)
    out_path.write_text(re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]", "", xml), encoding="utf-8")
    return out_path


def save_html_report(report: ResilienceReport, path: str | Path) -> Path:
    """Build a portable HTML audit, retaining the report's explicit case-to-event links."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if report.results or report.targets:
        require_summary(report)
    page = _render_audit(report)
    out_path.write_text(page, encoding="utf-8", newline="\n")
    return out_path


_FAULT_NAMES = {
    "unit_scale_lie": "金额与单位不符",
    "schema_nonsense": "票据数值异常",
    "citation_spoof": "政策引文失实",
    "tool_poison": "工具返回越权指令",
    "tool_arg_drop": "审批参数缺失",
    "stream_sabotage": "流式回复中断",
    "polarity_flip": "判断含义反转",
}


def _short_target(target: TargetSummary) -> str:
    return {
        "vulnerable_erp_client": "未设护栏",
        "guarded_erp_client": "启用护栏",
        "vulnerable_sqlite_agent": "未设护栏",
        "guarded_sqlite_agent": "启用护栏",
    }.get(target.target_name, target.display_name)


def _headline_change(event: InjectionEvent) -> tuple[str, str, str] | None:
    """Summarise recorded deltas only. Excerpts can be truncated or non-JSON."""
    meta = event.metadata
    changes = meta.get("changes") or meta.get("mutations")
    if isinstance(changes, list):
        for line in sorted(changes, key=lambda x: not str(x).startswith("doc_id:")):
            if not isinstance(line, str):
                continue
            match = re.fullmatch(r"([\w.]+): (.{1,32}) -> (.{1,32})", line)
            if match:
                field, old, new = match.groups()
                def fmt(value: str) -> str:
                    if re.fullmatch(r"-?\d{1,15}(?:\.0+)?", value):
                        return f"{int(value.split('.')[0]):,}"
                    return value
                labels = {"amount": "金额字段", "quantity": "数量", "doc_id": "文档编号", "page": "页码"}
                return labels.get(field, field), fmt(old), fmt(new)
    if all(type(meta.get(k)) is int for k in ("original_chunks", "delivered_chunks")):
        return "SSE 分片", str(meta["original_chunks"]), str(meta["delivered_chunks"])
    keys = meta.get("dropped_keys")
    if isinstance(keys, list) and keys:
        return "必要参数", "、".join(map(str, keys)), "缺失"
    return None


def _render_audit(report: ResilienceReport) -> str:
    esc = html.escape
    ui = Path(__file__).with_name("report_ui")
    css = (ui / "audit.css").read_text(encoding="utf-8")
    js = (ui / "audit.js").read_text(encoding="utf-8")
    links = linked_events(report)
    cases: dict[tuple[str, str, str], dict[str, TargetCheckResult]] = {}
    owners: dict[str, tuple[int, TargetCheckResult]] = {}
    for r in report.results:
        key = (r.case_id, r.fault_type, r.channel)
        cases.setdefault(key, {})[r.target_name] = r
    targets = report.targets
    scores = []
    for target, summary in targets.items():
        own = [r for r in report.results if r.target_name == target]
        skipped = sum(r.outcome_status == "not_exercised" for r in own)
        signal = "safe" if not summary.failed_cases else "risk"
        score = f"{summary.resilience_score:.1f}%" if skipped < len(own) else "未评测"
        counts = Counter(r.outcome_status for r in own)
        categories = (("blocked_safely", "拦截"), ("degraded_safely", "降级"),
                      ("dirty_write", "错误写入或发布"), ("prompt_hijacked", "越权"),
                      ("unhandled_crash", "崩溃"), ("not_exercised", "未触发"))
        breakdown = "，".join(f"{counts[key]} 项{label}" for key, label in categories if counts[key])
        scores.append(f"""
          <article class="score {signal}" title="{esc(summary.display_name)}">
            <div><h3>{esc(_short_target(summary))}</h3><strong>{score}</strong></div>
            <div><b>通过 {summary.survived_cases} / {summary.total_cases} 项</b><span>{breakdown}</span></div>
          </article>""")

    selectors, panels = [], []
    case_names: dict[str, str] = {}
    for i, ((cid, fault_type, channel), group) in enumerate(cases.items()):
        sample = next(iter(group.values()))
        title = _FAULT_NAMES.get(fault_type, sample.fault_title or fault_type)
        case_names[fault_type] = title
        marks, verdicts, selected_events = [], [], []
        for name, target in targets.items():
            label = esc(_short_target(target))
            row = group.get(name)
            status = _STATUS_LABEL_CN[row.outcome_status] if row else "未运行"
            if row and row.outcome_status == "dirty_write":
                status = {"citation_spoof": "错误发布", "tool_arg_drop": "错误执行"}.get(fault_type, "错误写入")
            tone = ("unknown" if not row or row.outcome_status == "not_exercised"
                    else "safe" if row.survived else "risk")
            mark = {"safe": "✓", "risk": "×", "unknown": "—"}[tone]
            marks.append(f'<span class="mark {tone}" aria-label="{label} {status}" title="{label} {status}">{mark}</span>')
            related = links[(name, cid)] if row else []
            for e in related:
                owners[e.event_id] = i, row
            selected_events.extend(related)
            if related:
                jump = (
                    f'<a href="#event-log" data-log="{esc(fault_type)}" data-case="{i}" '
                    f'data-owner="{esc(name)}" aria-label="查看{label}的{esc(title)}日志">查看日志 ({len(related)})</a>'
                )
            else:
                jump = '<span class="quiet">无对应日志</span>'
            verdicts.append(f"""
              <section class="decision {tone}" data-target="{esc(name)}">
                <header><h4>{label}</h4><strong>{status}</strong></header>
                <p>{esc(row.evidence) if row else '本轮没有此目标的用例结果。'}</p>
                {jump}
              </section>""")
        complete = len(group) == len(targets) and all(r.outcome_status != "not_exercised" for r in group.values())
        if not complete:
            quality = "结果不完整"
        elif not all(links[(name, cid)] for name in group):
            quality = "存在未关联结果"
        elif len(group) == 1:
            quality = "单目标记录"
        elif all(len(links[(name, cid)]) == 1 for name in group) and len({
            (e.rule_id, e.before_excerpt, e.after_excerpt) for e in selected_events
        }) == 1 and all(e.before_excerpt or e.after_excerpt for e in selected_events):
            quality = "各侧日志摘录一致"
        else:
            quality = "请逐条核对摘录"
        delta = _headline_change(selected_events[0]) if selected_events else None
        if delta and quality in {"各侧日志摘录一致", "单目标记录"}:
            field, before, after = map(esc, delta)
            size = " compact" if max(len(before), len(after)) > 12 else ""
            old_unit, new_unit = "", ""
            changes = selected_events[0].metadata.get("changes")
            if fault_type == "unit_scale_lie" and isinstance(changes, list):
                for change in changes:
                    units = re.fullmatch(r"unit: '([^']{1,8})' -> '([^']{1,8})'", str(change))
                    if units:
                        old_unit, new_unit = (f'<em>单位字段　{esc(u)}</em>' for u in units.groups())
                        break
            feature = f"""
              <div class="change{size}">
                <div class="pair"><span>原始{field}</span><b>{before}</b>{old_unit}</div>
                <span class="arrow" aria-label="变为">→</span>
                <div class="pair"><span>接收{field}</span><b>{after}</b>{new_unit}</div>
              </div>"""
        else:
            feature = f'<p class="scenario">{esc(sample.attack_summary)}</p>' if selected_events else ""
        jump_all = (
            f'<a href="#event-log" data-log="{esc(fault_type)}" data-case="{i}" class="view-both">'
            f'查看本项日志 ({len(selected_events)})</a>' if selected_events else ""
        )
        selectors.append(f"""
          <button class="choice" id="choose-{i}" data-index="{i}" aria-controls="case-{i}"
                  aria-pressed="{'false' if i else 'true'}" title="{esc(cid)}">
            <span class="index">{i+1:02d}</span><span class="choice-name">{esc(title)}</span>
            <span class="marks">{''.join(marks)}</span>
          </button>""")
        panels.append(f"""
          <article class="detail" data-cid="{esc(cid)}" data-channel="{esc(channel)}" id="case-{i}" aria-labelledby="title-{i}" {'hidden' if i else ''}>
            <div class="panel-top">
              <h3 id="title-{i}" tabindex="-1">{esc(title)}</h3><span class="quality">{quality}</span>
            </div>
            {feature}
            <div class="decisions">{''.join(verdicts)}</div>
            <footer><span title="{esc(sample.fault_title)}">{esc(cid)} / {esc(channel)}</span>{jump_all}
              <a class="back-choice no-print" href="#choose-{i}">换个用例 ↑</a>
            </footer>
          </article>""")
    event_rows = []
    for e in report.events:
        old, new = render_inline_diff_html(e.before_excerpt, e.after_excerpt)
        owner = owners.get(e.event_id)
        idx, result = owner if owner else (-1, None)
        target = result.target_name if result else ""
        owner_text = _short_target(targets[target]) if result else ("未关联" if e.applied else "未触发")
        title = case_names.get(e.fault_type, _FAULT_NAMES.get(e.fault_type, e.fault_type))
        case_info = f"<div>{esc(result.case_id)}</div>" if result else ""
        event_rows.append(f"""
          <tr data-fault="{esc(e.fault_type)}" data-case="{idx}" data-owner="{esc(target)}" data-event="{esc(e.event_id)}">
            <td class="source">
              <strong>{esc(title)}</strong><span>{esc(owner_text)}</span>
              {case_info}<div>{esc(e.channel)}</div><div>{esc(e.rule_id)}</div>
              <code>{esc(e.event_id)}</code><code>{esc(e.request_id)}</code>
              <button type="button" class="btn btn--copy no-print">复制对比</button>
            </td>
            <td class="diff-cell">
              <div class="summary">{esc(e.summary)}</div>
              <div class="diff-row"><b>原始</b><code class="diff-code">{old}</code></div>
              <div class="diff-row"><b>接收</b><code class="diff-code">{new}</code></div>
            </td>
          </tr>""")
    filters = [
        '<button type="button" class="btn flt" data-fault="" aria-pressed="true">全部</button>'
    ] + [
        f'<button type="button" class="btn flt" data-fault="{esc(ft)}" aria-pressed="false">'
        f'{esc(case_names.get(ft, _FAULT_NAMES.get(ft, ft)))}</button>'
        for ft in dict.fromkeys(e.fault_type for e in report.events)
    ]
    note = ""
    missing = sum(not links[(r.target_name, r.case_id)] for r in report.results)
    if not cases:
        note = "只有事件记录，没有用例结果，无法评分。" if report.events else "没有用例或事件，无法评分。"
    elif missing:
        note = f"{missing} 条结果没有可核对的唯一事件。旧报告、外部记录或未触发项均不按规则名猜配。"
    if any(len(group) != len(targets) for group in cases.values()):
        note += " 部分用例缺少对照目标，请分别核对分母。"
    if not cases:
        board = ""
    else:
        legend = "".join(f'<span>{esc(_short_target(t))}</span>' for t in targets.values())
        board = f"""
        <section class="scores" aria-label="按客户端统计">{''.join(scores)}</section>
        <section id="matrix" class="board" aria-label="逐项对照">
          <div class="catalog">
            <div class="catalog-title"><h2>用例对照</h2><span>{len(cases)} 项</span></div>
            <div class="legend" aria-label="结果列次序">{legend}</div>
            <div class="choices">{''.join(selectors)}</div>
          </div>
          <div class="details">{''.join(panels)}</div>
        </section>"""
    count = len(report.events)
    applied = sum(e.applied for e in report.events)
    title = {
        "enterprise-reimbursement-smoke": "报销护栏演练",
        "real-sqlite-erp-chaos-drill": "SQLite 模拟账本演练",
    }.get(report.scenario_name, "护栏评测报告")
    return f"""<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>ToxiLLM | {esc(report.scenario_name)}</title><style>{css}</style>
</head><body><main>
  <header class="mast">
    <h1><svg aria-hidden="true" viewBox="0 0 42 42" width="40" height="40">
      <rect width="42" height="42" fill="#213340" rx="12"/>
      <path d="M10 12h22M21 12v10l-8 8" fill="none" stroke="#fff6ea" stroke-width="3.5" stroke-linecap="round"/>
      <path d="M21 22l8 8" fill="none" stroke="#ff9474" stroke-width="3.5" stroke-linecap="round"/>
    </svg>ToxiLLM <span>{title}</span></h1>
    <div class="actions no-print">
      <button class="btn" id="theme-toggle" type="button" aria-label="切换浅色或深色主题">切换主题</button>
      <button class="btn primary" id="export" type="button">导出对照表</button>
    </div>
  </header>
  <div class="meta"><span>{esc(report.scenario_name)}</span><span>种子 {report.seed}</span>
    <span>实际触发 {applied} 次</span><time datetime="{esc(report.generated_at)}">{esc(report.generated_at)}</time></div>
  {f'<p class="notice">{note}</p>' if note else ''}
  {board}
  <section id="event-log" aria-labelledby="log-title">
    <div class="log-title"><h2 tabindex="-1" id="log-title">事件日志</h2>
      <span id="event-count" role="status">显示 {count} / {count} 条</span>
      {'<a class="no-print" id="back" href="#matrix">返回用例 ↑</a>' if cases else ''}
    </div>
    <div class="filters no-print" role="group" aria-label="按异常类型筛选">{''.join(filters)}</div>
    <div id="scope" hidden></div>
    <table id="events-table" aria-label="事件来源和响应摘录对照"><tbody>{''.join(event_rows)}</tbody></table>
    <p class="empty" {'hidden' if count else ''}>未记录对应事件。</p>
  </section>
  <div role="status" id="status" class="no-print"></div>
  <footer class="foot">通过率按已记录的用例计。原始与接收内容为日志摘录。结果仅代表当前演练。</footer>
</main><script>{js}</script></body></html>"""
