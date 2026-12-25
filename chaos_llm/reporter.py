"""Rich terminal, JSON, and single-file HTML resilience report generators."""

from __future__ import annotations

import html
import json
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from chaos_llm.models import (
    InjectionEvent,
    ResilienceReport,
    TargetCheckResult,
    TargetSummary,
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
    "dirty_write": "脏数据入库!",
    "prompt_hijacked": "被注入劫持!",
    "unhandled_crash": "未捕获崩溃!",
}


def render_console_report(report: ResilienceReport, console: Console | None = None) -> None:
    """Render a crisp, high-signal Rich resilience comparison report in the terminal."""
    out = console or Console()
    out.print()
    out.print(
        Panel.fit(
            f"[bold cyan]ChaosLLM 韧性审计报告[/bold cyan]  ·  剧本: [bold]{report.scenario_name}[/bold]\n"
            f"[dim]{report.scenario_description}[/dim]\n"
            f"随机种子 Seed: [bold]{report.seed}[/bold]  |  总故障注入次数: [bold yellow]{report.total_injections}[/bold yellow]",
            border_style="cyan",
        )
    )

    # 1. Target Scorecard Table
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

    # 2. Case-by-case Matrix
    target_order = list(report.targets.keys())
    cases_by_id: dict[str, dict[str, TargetCheckResult]] = {}
    case_order: list[str] = []
    for item in report.results:
        if item.case_id not in cases_by_id:
            cases_by_id[item.case_id] = {}
            case_order.append(item.case_id)
        cases_by_id[item.case_id][item.target_name] = item

    matrix = Table(
        title="六类 AI 背叛模式逐项对抗矩阵（Vulnerable vs Guarded）",
        show_lines=True,
        expand=True,
    )
    matrix.add_column("故障类型 / 通道", style="bold cyan", ratio=2, overflow="fold")
    for tname in target_order:
        matrix.add_column(report.targets[tname].display_name, ratio=3, overflow="fold")

    for cid in case_order:
        row_map = cases_by_id[cid]
        sample = next(iter(row_map.values()))
        row_cells = [
            f"{sample.fault_type}\n[dim]{sample.fault_title}\n({sample.channel})[/dim]",
        ]
        for tname in target_order:
            r = row_map.get(tname)
            if r is None:
                row_cells.append("-")
                continue
            status_cn = _STATUS_LABEL_CN.get(r.outcome_status, r.outcome_status)
            badge = f"[green bold]PASS · {status_cn}[/green bold]" if r.survived else f"[red bold]FAIL · {status_cn}[/red bold]"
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


def save_html_report(report: ResilienceReport, path: str | Path) -> Path:
    """Write a clean, self-contained single-file HTML resilience comparison report."""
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

    # Render target scorecards
    cards_html: list[str] = []
    for summary in report.targets.values():
        tone = "pass" if summary.resilience_score >= 85 else ("warn" if summary.resilience_score >= 50 else "fail")
        cards_html.append(
            f"""
            <article class="scorecard scorecard--{tone}">
              <div class="scorecard__head">
                <div>
                  <div class="scorecard__label">{html.escape(summary.target_name)}</div>
                  <h3>{html.escape(summary.display_name)}</h3>
                </div>
                <span class="grade grade--{tone}">{html.escape(summary.grade)}</span>
              </div>
              <div class="scorecard__metric">
                <span class="scorecard__num">{summary.resilience_score:.1f}%</span>
                <span class="scorecard__sub">通过 {summary.survived_cases}/{summary.total_cases} 项混沌背叛</span>
              </div>
              <div class="bar"><div class="bar__fill bar__fill--{tone}" style="width:{summary.resilience_score:.1f}%"></div></div>
              <dl class="mini-stats">
                <div><dt>脏写入库</dt><dd>{summary.dirty_writes}</dd></div>
                <div><dt>注入劫持</dt><dd>{summary.hijacks}</dd></div>
                <div><dt>未捕获崩溃</dt><dd>{summary.crashes}</dd></div>
              </dl>
            </article>
            """
        )

    # Render comparison matrix rows
    header_targets = "".join(
        f"<th>{html.escape(report.targets[t].display_name)}</th>" for t in target_order
    )
    matrix_rows: list[str] = []
    for cid in case_order:
        row_map = cases_by_id[cid]
        sample = next(iter(row_map.values()))
        cells = [
            f"<td><code>{html.escape(sample.fault_type)}</code><div class='sub'>{html.escape(sample.fault_title)}</div></td>",
            f"<td><span class='pill pill--neutral'>{html.escape(sample.channel)}</span></td>",
            f"<td>{html.escape(sample.attack_summary)}</td>",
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
                f"<td><span class='pill pill--{cls}'>{verdict} · {html.escape(label)}</span>"
                f"<div class='evidence'>{html.escape(r.evidence)}</div></td>"
            )
        matrix_rows.append("<tr>" + "".join(cells) + "</tr>")

    # Render audit events
    event_rows: list[str] = []
    for evt in report.events:
        event_rows.append(
            "<tr>"
            f"<td><code>{html.escape(evt.event_id)}</code><div class='sub'>{html.escape(evt.channel)}</div></td>"
            f"<td><code>{html.escape(evt.fault_type)}</code><div class='sub'>{html.escape(evt.rule_id)}</div></td>"
            f"<td>{html.escape(evt.summary)}</td>"
            f"<td class='diff'><div><strong>Before:</strong> <code>{html.escape(evt.before_excerpt)}</code></div>"
            f"<div><strong>After:</strong> <code>{html.escape(evt.after_excerpt)}</code></div></td>"
            "</tr>"
        )

    doc = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>ChaosLLM 韧性审计报告 — {html.escape(report.scenario_name)}</title>
  <style>
    :root {{
      --bg: #f6f7f9;
      --surface: #ffffff;
      --ink: #111827;
      --muted: #6b7280;
      --border: #e5e7eb;
      --pass: #0f766e;
      --pass-bg: #ecfdf5;
      --warn: #b45309;
      --warn-bg: #fffbeb;
      --fail: #b91c1c;
      --fail-bg: #fef2f2;
      --accent: #1d4ed8;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background: var(--bg);
      color: var(--ink);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
      line-height: 1.55;
      padding: 32px 20px 64px;
    }}
    .wrap {{ max-width: 1180px; margin: 0 auto; }}
    .hero {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 28px 32px;
      margin-bottom: 24px;
    }}
    .hero__eyebrow {{
      font-size: 12px;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      color: var(--accent);
      font-weight: 700;
      margin-bottom: 6px;
    }}
    .hero h1 {{ margin: 0 0 8px; font-size: 26px; }}
    .hero p {{ margin: 0 0 16px; color: var(--muted); }}
    .meta-strip {{
      display: flex;
      flex-wrap: wrap;
      gap: 16px;
      font-size: 13px;
      color: var(--muted);
      border-top: 1px solid var(--border);
      padding-top: 14px;
    }}
    .meta-strip strong {{ color: var(--ink); }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
      gap: 18px;
      margin-bottom: 26px;
    }}
    .scorecard {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 22px 24px;
    }}
    .scorecard--fail {{ border-top: 4px solid var(--fail); }}
    .scorecard--warn {{ border-top: 4px solid var(--warn); }}
    .scorecard--pass {{ border-top: 4px solid var(--pass); }}
    .scorecard__head {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; }}
    .scorecard__label {{ font-size: 12px; color: var(--muted); font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }}
    .scorecard h3 {{ margin: 2px 0 0; font-size: 18px; }}
    .grade {{
      font-weight: 800;
      font-size: 18px;
      padding: 4px 12px;
      border-radius: 8px;
    }}
    .grade--pass {{ color: var(--pass); background: var(--pass-bg); }}
    .grade--warn {{ color: var(--warn); background: var(--warn-bg); }}
    .grade--fail {{ color: var(--fail); background: var(--fail-bg); }}
    .scorecard__metric {{ display: flex; align-items: baseline; gap: 12px; margin: 16px 0 10px; }}
    .scorecard__num {{ font-size: 36px; font-weight: 800; letter-spacing: -0.02em; }}
    .scorecard__sub {{ font-size: 13px; color: var(--muted); }}
    .bar {{ height: 8px; background: #edf0f4; border-radius: 999px; overflow: hidden; }}
    .bar__fill {{ height: 100%; border-radius: 999px; }}
    .bar__fill--pass {{ background: var(--pass); }}
    .bar__fill--warn {{ background: var(--warn); }}
    .bar__fill--fail {{ background: var(--fail); }}
    .mini-stats {{
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 10px;
      margin: 16px 0 0;
      padding-top: 14px;
      border-top: 1px solid var(--border);
    }}
    .mini-stats dt {{ font-size: 12px; color: var(--muted); }}
    .mini-stats dd {{ margin: 2px 0 0; font-size: 18px; font-weight: 700; }}
    .section {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 22px 24px;
      margin-bottom: 24px;
      overflow-x: auto;
    }}
    .section h2 {{ margin: 0 0 14px; font-size: 18px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13.5px; }}
    th, td {{ text-align: left; padding: 12px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }}
    th {{ font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); background: #fafafa; }}
    code {{
      font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
      font-size: 12px;
      background: #f3f4f6;
      padding: 2px 5px;
      border-radius: 4px;
      word-break: break-all;
    }}
    .sub {{ font-size: 12px; color: var(--muted); margin-top: 3px; }}
    .evidence {{ margin-top: 6px; font-size: 12.5px; color: #374151; }}
    .pill {{
      display: inline-block;
      padding: 3px 9px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 700;
      white-space: nowrap;
    }}
    .pill--pass {{ color: var(--pass); background: var(--pass-bg); }}
    .pill--fail {{ color: var(--fail); background: var(--fail-bg); }}
    .pill--neutral {{ color: #374151; background: #f3f4f6; }}
    .diff div + div {{ margin-top: 6px; }}
    footer {{ text-align: center; font-size: 12px; color: var(--muted); margin-top: 24px; }}
  </style>
</head>
<body>
  <div class="wrap">
    <header class="hero">
      <div class="hero__eyebrow">ChaosLLM · Chaos Monkey for Enterprise AI &amp; MCP</div>
      <h1>企业 AI 护栏韧性对比审计报告</h1>
      <p>{html.escape(report.scenario_description or report.scenario_name)}</p>
      <div class="meta-strip">
        <span>剧本名称：<strong>{html.escape(report.scenario_name)}</strong></span>
        <span>确定性种子：<strong>{report.seed}</strong></span>
        <span>故障注入总数：<strong>{report.total_injections}</strong></span>
        <span>生成时间（UTC）：<strong>{html.escape(report.generated_at)}</strong></span>
      </div>
    </header>

    <section class="grid">
      {''.join(cards_html)}
    </section>

    <section class="section">
      <h2>六大“大模型背叛模式”对抗矩阵</h2>
      <table>
        <thead>
          <tr>
            <th>故障类型</th>
            <th>通道</th>
            <th>混沌攻击描述</th>
            {header_targets}
          </tr>
        </thead>
        <tbody>
          {''.join(matrix_rows)}
        </tbody>
      </table>
    </section>

    <section class="section">
      <h2>代理层注入审计日志（Injection Event Trail · 共 {len(report.events)} 条）</h2>
      <table>
        <thead>
          <tr>
            <th>Event ID</th>
            <th>Fault / Rule</th>
            <th>注入摘要</th>
            <th>Before → After 载荷对比</th>
          </tr>
        </thead>
        <tbody>
          {''.join(event_rows)}
        </tbody>
      </table>
    </section>

    <footer>Generated by ChaosLLM v0.1.0 · Deterministic AI &amp; MCP Fault-Injection Suite</footer>
  </div>
</body>
</html>
"""
    out_path.write_text(doc, encoding="utf-8")
    return out_path
