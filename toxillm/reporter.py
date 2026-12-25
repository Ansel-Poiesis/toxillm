"""Rich terminal, JSON, JUnit XML, and Frontend-Handbook-4.0 single-file HTML resilience reports."""

from __future__ import annotations

import difflib
import html
import json
import re
import xml.etree.ElementTree as ET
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
            grade=compute_grade(score),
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
    common_targets = sorted(set(before.targets) | set(after.targets))
    if target_name:
        common_targets = [t for t in common_targets if t == target_name or target_name.lower() in t.lower()]

    target_deltas: list[dict[str, object]] = []
    case_changes: list[dict[str, object]] = []
    regressions: list[dict[str, object]] = []
    fixes: list[dict[str, object]] = []

    before_map = {(r.target_name, r.case_id): r for r in before.results}
    after_map = {(r.target_name, r.case_id): r for r in after.results}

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
            if b_ok is True and a_ok is False:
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

    root = ET.Element("testsuites", name=f"toxillm:{report.scenario_name}")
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

    tree = ET.ElementTree(root)
    ET.indent(tree, space="  ")
    tree.write(out_path, encoding="utf-8", xml_declaration=True)
    return out_path


def save_html_report(report: ResilienceReport, path: str | Path) -> Path:
    """Write a self-contained single-file HTML report with offline inline diff and dual themes."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    target_order = list(report.targets.keys())
    cases_by_id: dict[str, dict[str, TargetCheckResult]] = {}
    case_order: list[str] = []
    for item in report.results:
        if item.case_id not in cases_by_id:
            cases_by_id[item.case_id] = {}
            case_order.append(item.case_id)
        cases_by_id[item.case_id][item.target_name] = item

    cards_html: list[str] = []
    for summary in report.targets.values():
        tone = "pass" if summary.resilience_score >= 85 else ("warn" if summary.resilience_score >= 50 else "fail")
        cards_html.append(
            f"""
            <article class="card card--{tone}">
              <div class="card__top">
                <div>
                  <h3 class="card__title">{html.escape(summary.display_name)}</h3>
                  <div class="mono-id">{html.escape(summary.target_name)}</div>
                </div>
                <span class="badge badge--{tone}">{html.escape(summary.grade)}</span>
              </div>
              <div class="card__score">
                <span class="score-num">{summary.resilience_score:.1f}%</span>
                <span class="score-meta">通过 {summary.survived_cases} / {summary.total_cases} 项</span>
              </div>
              <div class="meter" aria-hidden="true"><div class="meter__fill meter__fill--{tone}" style="width:{summary.resilience_score:.1f}%"></div></div>
              <dl class="kpis">
                <div><dt>脏写入库</dt><dd class="{'kpi-bad' if summary.dirty_writes else 'kpi-ok'}">{summary.dirty_writes}</dd></div>
                <div><dt>注入劫持</dt><dd class="{'kpi-bad' if summary.hijacks else 'kpi-ok'}">{summary.hijacks}</dd></div>
                <div><dt>未捕获崩溃</dt><dd class="{'kpi-bad' if summary.crashes else 'kpi-ok'}">{summary.crashes}</dd></div>
              </dl>
            </article>
            """
        )

    header_targets = "".join(
        f"<th>{html.escape(report.targets[t].display_name)}</th>" for t in target_order
    )
    matrix_rows: list[str] = []
    for cid in case_order:
        row_map = cases_by_id[cid]
        sample = next(iter(row_map.values()))
        cells = [
            f"<td class='fault-cell'><code class='tag-code'>{html.escape(sample.fault_type)}</code><div class='cell-desc'>{html.escape(sample.fault_title)}</div></td>",
            f"<td><span class='chip'>{html.escape(sample.channel)}</span></td>",
            f"<td class='attack-cell'>{html.escape(sample.attack_summary)}</td>",
        ]
        for tname in target_order:
            r = row_map.get(tname)
            if r is None:
                cells.append("<td>-</td>")
                continue
            cls = "pass" if r.survived else "fail"
            label = _STATUS_LABEL_CN.get(r.outcome_status, r.outcome_status)
            verdict = "PASS" if r.survived else "FAIL"
            cells.append(
                f"<td><span class='verdict verdict--{cls}'>{verdict} {html.escape(label)}</span>"
                f"<div class='evidence'>{html.escape(r.evidence)}</div></td>"
            )
        matrix_rows.append("<tr>" + "".join(cells) + "</tr>")

    fault_types = sorted({e.fault_type for e in report.events})
    filter_buttons = [
        '<button type="button" class="btn flt is-active" data-fault="all" aria-pressed="true"><span class="btn__in">全部</span></button>'
    ] + [
        f'<button type="button" class="btn flt" data-fault="{html.escape(ft)}" aria-pressed="false"><span class="btn__in">{html.escape(ft)}</span></button>'
        for ft in fault_types
    ]

    total_events = len(report.events)
    event_rows: list[str] = []
    for evt in report.events:
        before_diff_html, after_diff_html = render_inline_diff_html(evt.before_excerpt, evt.after_excerpt)
        copy_blob = f"Rule: {evt.rule_id} ({evt.fault_type})\nBefore: {evt.before_excerpt}\nAfter: {evt.after_excerpt}"
        event_rows.append(
            f"<tr data-fault='{html.escape(evt.fault_type)}'>"
            f"<td class='rule-cell'><code class='tag-code'>{html.escape(evt.fault_type)}</code><div class='mono-id'>{html.escape(evt.rule_id)}</div></td>"
            f"<td><span class='chip'>{html.escape(evt.channel)}</span></td>"
            f"<td class='summary-cell'>{html.escape(evt.summary)}</td>"
            f"<td class='diff-cell'>"
            f"<div class='diff-box'>"
            f"<div class='diff-row'><span class='diff-lbl diff-lbl--base'>改前</span><code class='diff-code'>{before_diff_html}</code></div>"
            f"<div class='diff-row'><span class='diff-lbl diff-lbl--mut'>改后</span><code class='diff-code'>{after_diff_html}</code></div>"
            f"</div>"
            f"<div class='diff-actions no-print'>"
            f"<button type='button' class='btn btn--copy' data-copy='{html.escape(copy_blob, quote=True)}'><span class='btn__in'>复制对比</span></button>"
            f"</div>"
            f"</td>"
            "</tr>"
        )

    doc = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="light dark" />
  <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%231e2430'/%3E%3Cpath d='M9 10h14M16 10v13' stroke='%23f97352' stroke-width='3.2' stroke-linecap='round'/%3E%3C/svg%3E" />
  <title>ToxiLLM 韧性审计报告 — {html.escape(report.scenario_name)}</title>
  <style>
    :root {{
      color-scheme: light dark;
      --bg: oklch(0.976 0.004 250);
      --surface: oklch(1 0 0);
      --surface-subtle: oklch(0.985 0.003 250);
      --ink: oklch(0.20 0.015 255);
      --ink-2: oklch(0.43 0.014 255);
      --border: oklch(0.89 0.007 250);
      --meter-track: oklch(0.92 0.006 250);
      --pass: oklch(0.46 0.125 162);
      --pass-bg: oklch(0.955 0.032 162);
      --warn: oklch(0.52 0.145 72);
      --warn-bg: oklch(0.96 0.036 78);
      --fail: oklch(0.50 0.185 26);
      --fail-bg: oklch(0.96 0.032 26);
      --accent: oklch(0.46 0.155 255);
      --del-bg: oklch(0.935 0.028 250);
      --del-ink: oklch(0.32 0.065 255);
      --ins-bg: oklch(0.93 0.072 28);
      --ins-ink: oklch(0.43 0.185 26);
      --radius-lg: 14px;
      --radius-md: 10px;
      --radius-sm: 6px;
    }}
    @media (prefers-color-scheme: dark) {{
      :root:not([data-theme="light"]) {{
        --bg: oklch(0.165 0.012 255);
        --surface: oklch(0.21 0.014 255);
        --surface-subtle: oklch(0.245 0.015 255);
        --ink: oklch(0.935 0.006 250);
        --ink-2: oklch(0.73 0.012 252);
        --border: oklch(0.31 0.015 255);
        --meter-track: oklch(0.28 0.015 255);
        --pass: oklch(0.74 0.13 162);
        --pass-bg: oklch(0.27 0.045 162);
        --warn: oklch(0.78 0.13 76);
        --warn-bg: oklch(0.29 0.048 76);
        --fail: oklch(0.73 0.165 25);
        --fail-bg: oklch(0.28 0.055 25);
        --accent: oklch(0.72 0.14 252);
        --del-bg: oklch(0.29 0.04 252);
        --del-ink: oklch(0.84 0.06 250);
        --ins-bg: oklch(0.32 0.085 26);
        --ins-ink: oklch(0.86 0.125 25);
      }}
    }}
    :root[data-theme="dark"] {{
      --bg: oklch(0.165 0.012 255);
      --surface: oklch(0.21 0.014 255);
      --surface-subtle: oklch(0.245 0.015 255);
      --ink: oklch(0.935 0.006 250);
      --ink-2: oklch(0.73 0.012 252);
      --border: oklch(0.31 0.015 255);
      --meter-track: oklch(0.28 0.015 255);
      --pass: oklch(0.74 0.13 162);
      --pass-bg: oklch(0.27 0.045 162);
      --warn: oklch(0.78 0.13 76);
      --warn-bg: oklch(0.29 0.048 76);
      --fail: oklch(0.73 0.165 25);
      --fail-bg: oklch(0.28 0.055 25);
      --accent: oklch(0.72 0.14 252);
      --del-bg: oklch(0.29 0.04 252);
      --del-ink: oklch(0.84 0.06 250);
      --ins-bg: oklch(0.32 0.085 26);
      --ins-ink: oklch(0.86 0.125 25);
    }}
    * {{ box-sizing: border-box; }}
    ::selection {{ background: color-mix(in oklch, var(--accent) 24%, transparent); color: var(--ink); }}
    :focus-visible {{ outline: 2px solid var(--accent); outline-offset: 2px; border-radius: var(--radius-sm); }}
    body {{
      margin: 0;
      background: var(--bg);
      color: var(--ink);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
      font-size: 16px;
      line-height: 1.65;
      padding: 24px 20px 56px;
    }}
    .wrap {{ max-width: 1240px; margin: 0 auto; }}
    .header {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      padding: 22px 26px;
      margin-bottom: 18px;
    }}
    .header__top {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px 16px;
      margin-bottom: 14px;
    }}
    .header h1 {{
      margin: 0;
      font-size: clamp(21px, 2.6vw, 26px);
      line-height: 1.22;
      font-weight: 700;
      letter-spacing: -0.015em;
      text-wrap: balance;
    }}
    .meta {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px 22px;
      padding-top: 14px;
      border-top: 1px solid var(--border);
      font-size: 15px;
      color: var(--ink-2);
    }}
    .meta strong {{ color: var(--ink); font-variant-numeric: tabular-nums; }}
    .score-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(min(100%, 320px), 1fr));
      gap: 16px;
      margin-bottom: 18px;
    }}
    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      padding: 20px 22px;
    }}
    .card--fail {{ background: color-mix(in oklch, var(--fail-bg) 36%, var(--surface)); border-color: color-mix(in oklch, var(--fail) 26%, var(--border)); }}
    .card--pass {{ background: color-mix(in oklch, var(--pass-bg) 36%, var(--surface)); border-color: color-mix(in oklch, var(--pass) 26%, var(--border)); }}
    .card__top {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; }}
    .card__title {{ margin: 0; font-size: 19px; line-height: 1.26; font-weight: 700; text-wrap: balance; }}
    .mono-id {{
      margin-top: 4px;
      font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
      font-size: 14px;
      color: var(--ink-2);
      overflow-wrap: anywhere;
    }}
    .badge {{
      display: inline-flex;
      align-items: center;
      justify-content: center;
      min-width: 44px;
      height: 34px;
      padding: 0 12px;
      border-radius: var(--radius-sm);
      font-size: 17px;
      font-weight: 800;
      white-space: nowrap;
    }}
    .badge--pass {{ color: var(--pass); background: var(--pass-bg); }}
    .badge--warn {{ color: var(--warn); background: var(--warn-bg); }}
    .badge--fail {{ color: var(--fail); background: var(--fail-bg); }}
    .card__score {{ display: flex; align-items: baseline; gap: 12px; margin: 14px 0 10px; }}
    .score-num {{ font-size: 36px; line-height: 1.1; font-weight: 800; letter-spacing: -0.02em; font-variant-numeric: tabular-nums; }}
    .score-meta {{ font-size: 15px; color: var(--ink-2); font-variant-numeric: tabular-nums; }}
    .meter {{ height: 8px; background: var(--meter-track); border-radius: 999px; overflow: hidden; }}
    .meter__fill {{ height: 100%; border-radius: 999px; }}
    .meter__fill--pass {{ background: var(--pass); }}
    .meter__fill--warn {{ background: var(--warn); }}
    .meter__fill--fail {{ background: var(--fail); }}
    .kpis {{
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 12px;
      margin: 16px 0 0;
      padding-top: 14px;
      border-top: 1px solid var(--border);
    }}
    .kpis dt {{ font-size: 14px; color: var(--ink-2); }}
    .kpis dd {{ margin: 2px 0 0; font-size: 20px; font-weight: 700; font-variant-numeric: tabular-nums; }}
    .kpi-bad {{ color: var(--fail); }}
    .kpi-ok {{ color: var(--pass); }}
    .panel {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      padding: 20px 22px;
      margin-bottom: 18px;
    }}
    .panel__head {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px 16px;
      margin-bottom: 14px;
    }}
    .panel__title-group {{ display: flex; flex-wrap: wrap; align-items: baseline; gap: 10px 14px; }}
    .panel h2 {{ margin: 0; font-size: 20px; line-height: 1.25; font-weight: 700; text-wrap: balance; }}
    .count-pill {{
      font-size: 14px;
      font-weight: 600;
      color: var(--ink-2);
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
    }}
    .table-wrap {{ overflow-x: auto; scrollbar-width: none; -webkit-overflow-scrolling: touch; }}
    .table-wrap::-webkit-scrollbar {{ display: none; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 15px; }}
    th, td {{ text-align: left; padding: 13px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }}
    th {{ background: var(--surface-subtle); color: var(--ink-2); font-weight: 600; white-space: nowrap; }}
    tbody tr:last-child td {{ border-bottom: none; }}
    .fault-cell {{ min-width: 220px; }}
    .rule-cell {{ min-width: 232px; }}
    .rule-cell .mono-id {{ white-space: nowrap; }}
    .attack-cell {{ min-width: 220px; max-width: 340px; text-wrap: pretty; }}
    .summary-cell {{ min-width: 210px; max-width: 320px; text-wrap: pretty; }}
    .cell-desc {{ margin-top: 6px; color: var(--ink-2); text-wrap: pretty; }}
    code {{
      font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
      font-size: 14px;
      background: var(--surface-subtle);
      border: 1px solid var(--border);
      padding: 2px 6px;
      border-radius: var(--radius-sm);
      word-break: break-word;
    }}
    .tag-code {{ white-space: nowrap; word-break: normal; display: inline-block; font-weight: 600; }}
    .chip {{
      display: inline-block;
      padding: 2px 10px;
      border-radius: 999px;
      background: var(--surface-subtle);
      border: 1px solid var(--border);
      color: var(--ink-2);
      font-size: 14px;
      white-space: nowrap;
    }}
    .verdict {{
      display: inline-block;
      padding: 3px 10px;
      border-radius: 999px;
      font-size: 14px;
      font-weight: 700;
      white-space: nowrap;
    }}
    .verdict--pass {{ color: var(--pass); background: var(--pass-bg); }}
    .verdict--fail {{ color: var(--fail); background: var(--fail-bg); }}
    .evidence {{ margin-top: 8px; color: var(--ink); text-wrap: pretty; }}
    .filters {{ display: flex; flex-wrap: wrap; gap: 8px; }}
    .btn {{
      appearance: none;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      min-height: 36px;
      padding: 0 13px;
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      background: var(--surface);
      color: var(--ink);
      font-family: inherit;
      font-size: 15px;
      font-weight: 600;
      line-height: 1;
      cursor: pointer;
      white-space: nowrap;
      transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease;
    }}
    .btn__in {{ display: inline-block; transition: transform 110ms cubic-bezier(0.23, 1, 0.32, 1); }}
    .btn:active .btn__in {{ transform: scale(0.97); }}
    @media (hover: hover) {{
      .btn:hover {{ background: var(--surface-subtle); border-color: color-mix(in oklch, var(--ink) 28%, var(--border)); }}
    }}
    .btn.is-active {{ background: var(--ink); color: var(--surface); border-color: var(--ink); }}
    .btn--theme {{ min-width: 96px; }}
    .btn--copy {{ min-width: 88px; min-height: 32px; padding: 0 10px; font-size: 14px; }}
    .diff-cell {{ min-width: 340px; }}
    .diff-box {{ display: flex; flex-direction: column; gap: 8px; }}
    .diff-row {{ display: flex; align-items: baseline; gap: 8px; }}
    .diff-lbl {{
      display: inline-flex;
      align-items: center;
      justify-content: center;
      font-size: 14px;
      font-weight: 700;
      min-width: 44px;
      padding: 2px 7px;
      border-radius: var(--radius-sm);
      white-space: nowrap;
    }}
    .diff-lbl--base {{ background: var(--del-bg); color: var(--del-ink); }}
    .diff-lbl--mut {{ background: var(--ins-bg); color: var(--ins-ink); }}
    .diff-code {{ flex: 1; line-height: 1.55; padding: 5px 8px; }}
    .d-del {{
      background: var(--del-bg);
      color: var(--del-ink);
      text-decoration: line-through;
      text-decoration-thickness: 1.5px;
      padding: 0 3px;
      border-radius: 4px;
    }}
    .d-ins {{
      background: var(--ins-bg);
      color: var(--ins-ink);
      text-decoration: none;
      font-weight: 700;
      padding: 0 3px;
      border-radius: 4px;
    }}
    .diff-actions {{ margin-top: 8px; display: flex; justify-content: flex-end; }}
    .is-hidden {{ display: none; }}
    @media (max-width: 640px) {{
      body {{ padding: 14px 12px 40px; }}
      .header, .card, .panel {{ padding: 16px; }}
      .diff-cell {{ min-width: 280px; }}
    }}
    @media print {{
      body {{ background: #fff; color: #111; padding: 0; font-size: 13px; }}
      .no-print {{ display: none !important; }}
      .header, .card, .panel {{ border-color: #d4d4d8; break-inside: avoid; }}
      tr {{ break-inside: avoid; }}
      .table-wrap {{ overflow: visible; }}
    }}
  </style>
</head>
<body>
  <div class="wrap">
    <header class="header">
      <div class="header__top">
        <h1>ToxiLLM 企业 AI 护栏韧性审计报告</h1>
        <button type="button" id="theme-toggle" class="btn btn--theme no-print" aria-label="切换浅色或深色主题">
          <span class="btn__in">切换主题</span>
        </button>
      </div>
      <div class="meta">
        <span>剧本 <strong>{html.escape(report.scenario_name)}</strong></span>
        <span>随机种子 <strong>{report.seed}</strong></span>
        <span>故障注入 <strong>{report.total_injections}</strong> 次</span>
        <span>生成时间 <strong>{html.escape(report.generated_at)}</strong></span>
      </div>
    </header>

    <section class="score-grid">
      {''.join(cards_html)}
    </section>

    <section class="panel">
      <div class="panel__head">
        <h2>语义与协议背叛对抗矩阵</h2>
      </div>
      <div class="table-wrap" tabindex="0" aria-label="语义与协议背叛对抗矩阵表格">
        <table>
          <thead>
            <tr>
              <th>故障类型</th>
              <th>通道</th>
              <th>注入机理</th>
              {header_targets}
            </tr>
          </thead>
          <tbody>
            {''.join(matrix_rows)}
          </tbody>
        </table>
      </div>
    </section>

    <section class="panel">
      <div class="panel__head">
        <div class="panel__title-group">
          <h2>代理层注入审计日志</h2>
          <span id="event-count" class="count-pill">显示 {total_events} / {total_events} 条</span>
        </div>
        <div class="filters no-print" role="group" aria-label="按故障类型筛选">
          {''.join(filter_buttons)}
        </div>
      </div>
      <div class="table-wrap" tabindex="0" aria-label="代理层注入审计日志表格">
        <table id="events-table">
          <thead>
            <tr>
              <th>故障与规则</th>
              <th>通道</th>
              <th>注入摘要</th>
              <th>载荷改前改后高亮对比</th>
            </tr>
          </thead>
          <tbody>
            {''.join(event_rows)}
          </tbody>
        </table>
      </div>
    </section>
  </div>
  <script>
    (function () {{
      var root = document.documentElement;
      var themeBtn = document.getElementById('theme-toggle');
      function effectiveTheme() {{
        var explicit = root.getAttribute('data-theme');
        if (explicit === 'dark' || explicit === 'light') return explicit;
        return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
      }}
      function syncThemeLabel() {{
        if (!themeBtn) return;
        var cur = effectiveTheme();
        themeBtn.querySelector('.btn__in').textContent = cur === 'dark' ? '浅色模式' : '深色模式';
      }}
      syncThemeLabel();
      if (themeBtn) {{
        themeBtn.addEventListener('click', function () {{
          var next = effectiveTheme() === 'dark' ? 'light' : 'dark';
          root.setAttribute('data-theme', next);
          syncThemeLabel();
        }});
      }}

      var rows = Array.prototype.slice.call(document.querySelectorAll('#events-table tbody tr'));
      var countEl = document.getElementById('event-count');
      var total = rows.length;
      document.querySelectorAll('.flt').forEach(function (btn) {{
        btn.addEventListener('click', function () {{
          document.querySelectorAll('.flt').forEach(function (b) {{
            b.classList.remove('is-active');
            b.setAttribute('aria-pressed', 'false');
          }});
          btn.classList.add('is-active');
          btn.setAttribute('aria-pressed', 'true');
          var target = btn.getAttribute('data-fault');
          var shown = 0;
          rows.forEach(function (row) {{
            var show = target === 'all' || row.getAttribute('data-fault') === target;
            row.classList.toggle('is-hidden', !show);
            if (show) shown += 1;
          }});
          if (countEl) countEl.textContent = '显示 ' + shown + ' / ' + total + ' 条';
        }});
      }});

      function fallbackCopy(text) {{
        var ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        try {{ document.execCommand('copy'); }} catch (e) {{}}
        document.body.removeChild(ta);
      }}
      document.querySelectorAll('.btn--copy').forEach(function (btn) {{
        btn.addEventListener('click', function () {{
          var text = btn.getAttribute('data-copy') || '';
          var label = btn.querySelector('.btn__in');
          var done = function () {{
            label.textContent = '已复制';
            setTimeout(function () {{ label.textContent = '复制对比'; }}, 1400);
          }};
          if (navigator.clipboard && navigator.clipboard.writeText) {{
            navigator.clipboard.writeText(text).then(done).catch(function () {{ fallbackCopy(text); done(); }});
          }} else {{
            fallbackCopy(text);
            done();
          }}
        }});
      }});
    }})();
  </script>
</body>
</html>
"""
    out_path.write_text(doc, encoding="utf-8")
    return out_path
