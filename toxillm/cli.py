"""Typer CLI entry point for ToxiLLM v3.0 (lazy-imported subcommands for fast startup)."""

from __future__ import annotations

import os
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional

import typer

if TYPE_CHECKING:
    from toxillm.models import ResilienceReport

app = typer.Typer(
    name="toxillm",
    help="ToxiLLM v3.0 — Toxiproxy for LLMs & MCP（多协议语义背叛混沌代理、VCR 录播、SARIF 2.1.0 与韧性棘轮）。",
    no_args_is_help=True,
)


def _console() -> Any:
    from rich.console import Console

    return Console()


def _default_scenario_path() -> Path:
    return Path(__file__).resolve().parent / "demos" / "enterprise_smoke.yaml"


def _resolve_gate_target(targets: Mapping[str, object], target_name: str | None) -> str:
    """Never select the first substring match or silently fall back to another client."""
    import re

    if target_name is not None and target_name in targets:
        return target_name
    name = "guarded" if target_name is None else target_name.strip().casefold()
    matches = [key for key in targets if key.casefold() == name]
    if not matches and name == "guarded":
        matches = [key for key in targets if name in re.split(r"[\W_]+", key.casefold())]
    elif not matches and name:
        matches = [key for key in targets if name in key.casefold()]
    if len(matches) != 1:
        raise typer.BadParameter(f"目标 {name!r} 须唯一匹配，可选 {', '.join(targets)}", param_hint="--target")
    return matches[0]


def _validate_min_score(value: float) -> float:
    if not 0 <= value <= 100:
        raise typer.BadParameter("最低分须为 0 至 100 之间的有限数字")
    return value


def _score_gate(report: ResilienceReport, min_score: float, target: str | None = None) -> None:
    """Use case counts before display rounding and require evidence for local drills."""
    if min_score == 0:
        return
    from decimal import Decimal

    from toxillm.reporter import linked_events, require_summary

    try:
        require_summary(report)
    except ValueError as exc:
        raise typer.BadParameter(str(exc), param_hint="report") from exc
    key = _resolve_gate_target(report.targets, target)
    expected = {(r.case_id, r.fault_type, r.channel) for r in report.results}
    observed = {r.case_id for r in report.results if r.target_name == key}
    if len(observed) != len(expected):
        raise typer.BadParameter(f"{key} 用例缺失或输入不一致", param_hint="report")
    links = linked_events(report)
    for row in report.results:
        if row.target_name != key:
            continue
        if row.outcome_status == "not_exercised" or not links[(key, row.case_id)]:
            raise typer.BadParameter(f"{key} / {row.case_id} 缺少本次有效事件", param_hint="report")
    summary = report.targets[key]
    passed, count = summary.survived_cases, summary.total_cases
    if 100 * passed < Decimal(str(min_score)) * count:
        typer.echo(f"CI 门禁未通过，{key} 通过 {passed}/{count} 项，低于 {min_score:g}%", err=True)
        raise typer.Exit(code=2)


def _format_rule_schedule(rule: Any) -> str:
    parts: list[str] = []
    if getattr(rule, "on_calls", None):
        parts.append(f"on={rule.on_calls}")
    if getattr(rule, "after_calls", None) is not None:
        parts.append(f"after>{rule.after_calls}")
    if getattr(rule, "max_triggers", None) is not None:
        parts.append(f"max={rule.max_triggers}")
    return ", ".join(parts) if parts else "every"


@app.command("list-faults")
def list_faults() -> None:
    """列出全部已注册的语义与协议混沌故障注入器（含 OWASP ASI/MCP 映射与第三方插件）。"""
    from rich.table import Table

    from toxillm.faults import default_registry
    from toxillm.redaction import owasp_for_fault

    console = _console()
    table = Table(
        title="ToxiLLM v3.0 已注册故障注入器清单（Registered Faults）",
        show_lines=True,
        expand=True,
    )
    table.add_column("Fault Type", style="bold cyan", ratio=2, overflow="fold")
    table.add_column("名称 / 来源", style="bold", ratio=2, overflow="fold")
    table.add_column("OWASP ASI / MCP", style="yellow", ratio=2, overflow="fold")
    table.add_column("支持阶段 / 流式语义", style="green", ratio=2, overflow="fold")
    table.add_column("机制说明", ratio=4, overflow="fold")

    for meta in default_registry.list_metadata():
        stream_tag = "stream=True 支持" if meta.supports_streaming_semantics else "传输层流式破坏"
        source = default_registry.get_source(meta.fault_type)
        asi_default, mcp_default, sev_default = owasp_for_fault(meta.fault_type)
        asi = list(meta.owasp_asi) if meta.owasp_asi else asi_default
        mcp = list(meta.owasp_mcp) if meta.owasp_mcp else mcp_default
        sev = meta.severity or sev_default
        owasp_lines: list[str] = []
        if asi:
            owasp_lines.append("ASI: " + ", ".join(asi))
        if mcp:
            owasp_lines.append("MCP: " + ", ".join(mcp))
        owasp_lines.append(f"[dim]severity={sev}[/dim]")
        table.add_row(
            meta.fault_type,
            f"{meta.title}\n[magenta]{meta.category}[/magenta] [dim]({source})[/dim]",
            "\n".join(owasp_lines),
            f"{', '.join(meta.supported_stages)}\n[dim]{stream_tag}[/dim]",
            meta.description,
        )
    console.print(table)


@app.command("compile-invariants")
def compile_invariants(
    invariants_file: Path = typer.Argument(
        ...,
        exists=True,
        help="invariants.v1.json 路径（如 DriftRadar 导出契约）",
    ),
    out: Path = typer.Option(
        Path(".runtime/compiled_scenario.yaml"),
        "--out",
        "-o",
        help="输出自动编译的 YAML 混沌剧本路径",
    ),
    seed: int = typer.Option(20261225, "--seed", help="确定性随机种子"),
) -> None:
    """消费 `invariants.v1.json`，自动编译严格通过参数校验的 YAML 混沌剧本。"""
    from toxillm.invariants_compiler import compile_invariants_to_scenario, save_scenario_yaml

    console = _console()
    scenario = compile_invariants_to_scenario(invariants_file, seed=seed)
    saved = save_scenario_yaml(scenario, out)
    console.print(
        f"[bold green]已编译并校验混沌剧本：[/bold green]{saved.resolve()} "
        f"([cyan]{len(scenario.rules)}[/cyan] 条靶向故障规则)"
    )


@app.command("proxy")
def run_proxy(
    scenario: Optional[Path] = typer.Option(
        None,
        "--scenario",
        "-s",
        help="YAML 混沌剧本路径（默认使用内置 enterprise_smoke.yaml）",
    ),
    host: str = typer.Option("127.0.0.1", "--host", help="监听地址（默认仅 loopback）"),
    port: int = typer.Option(8787, "--port", "-p", help="监听端口"),
    upstream_url: Optional[str] = typer.Option(
        None,
        "--upstream-url",
        help="真实上游 LLM 地址（支持 OpenAI / Anthropic，自动规避 /v1 双拼）",
    ),
    api_key: Optional[str] = typer.Option(
        None,
        "--api-key",
        envvar="OPENAI_API_KEY",
        help="转发真实上游时使用的默认 API Key",
    ),
    mode: Optional[str] = typer.Option(
        None,
        "--mode",
        help="上游模式：mock | forward | record | replay",
    ),
    cassette: Optional[Path] = typer.Option(
        None,
        "--cassette",
        help="VCR 录播卡带 JSONL 路径（配合 --mode record 或 replay 使用）",
    ),
    mcp_upstream: Optional[str] = typer.Option(
        None,
        "--mcp-upstream",
        help="远端 Streamable HTTP MCP Server URL（挂在 /mcp 端点透传并注入故障）",
    ),
    event_log: Optional[Path] = typer.Option(
        Path(".runtime/toxillm_events.jsonl"),
        "--event-log",
        help="注入事件 JSONL 审计输出路径",
    ),
    trace_out: Optional[Path] = typer.Option(
        None,
        "--trace-out",
        help="真实代理会话轨迹 JSONL 录制路径（兼容 ContextMRI）",
    ),
    control_token: Optional[str] = typer.Option(
        None,
        "--control-token",
        envvar="TOXILLM_CONTROL_TOKEN",
        help="可选控制面访问令牌（保护 /_toxi/* 与 /_chaos/*）",
    ),
    upstream_timeout: float = typer.Option(
        300.0,
        "--upstream-timeout",
        envvar="TOXILLM_UPSTREAM_TIMEOUT",
        help="上游 LLM / MCP 读取超时（秒，默认 300s 以兼容慢推理模型）",
    ),
    max_events: int = typer.Option(
        10_000,
        "--max-events",
        envvar="TOXILLM_MAX_EVENTS",
        help="内存中保留的最大事件环形缓冲条数（默认 10000，防长跑 OOM）",
    ),
    allow_insecure_remote: bool = typer.Option(
        False,
        "--allow-insecure-remote",
        help="显式允许在未配置 --control-token 时绑定非 loopback 地址（高风险，默认拒绝）",
    ),
    no_redact: bool = typer.Option(
        False,
        "--no-redact",
        help="禁用默认敏感凭证脱敏（仅限离线隔离调试）",
    ),
) -> None:
    """启动多协议混沌反向代理服务（OpenAI Chat/Responses + Anthropic + Gemini + /mcp + /_toxi/ui）。"""
    import uvicorn

    from toxillm.models import ChaosScenario, UpstreamMode
    from toxillm.proxy import create_app
    from toxillm.scenario import load_scenario

    console = _console()
    effective_token = (control_token or "").strip() or None
    if host not in ("127.0.0.1", "localhost", "::1"):
        if not effective_token and not allow_insecure_remote:
            typer.echo(
                f"SECURITY ERROR: Refusing to bind unauthenticated ToxiLLM proxy to non-loopback host '{host}'. "
                "Provide --control-token (or TOXILLM_CONTROL_TOKEN), or explicitly pass --allow-insecure-remote.",
                err=True,
            )
            raise typer.Exit(code=2)
        console.print(
            f"[bold yellow]SECURITY WARNING:[/bold yellow] Binding ToxiLLM proxy to non-loopback host '{host}'. "
            + (
                "Control plane is protected by --control-token."
                if effective_token
                else "Unauthenticated remote binding explicitly overridden via --allow-insecure-remote."
            )
        )

    scenario_path = scenario or _default_scenario_path()
    if scenario_path.exists():
        loaded = load_scenario(scenario_path)
    else:
        loaded = ChaosScenario(name="default-empty", description="Empty runtime scenario")

    resolved_mode: UpstreamMode | None = None
    if mode is not None:
        if mode not in ("mock", "forward", "record", "replay"):
            raise typer.BadParameter("mode must be one of: mock, forward, record, replay")
        resolved_mode = mode  # type: ignore[assignment]
    elif upstream_url:
        resolved_mode = "forward"

    fastapi_app = create_app(
        loaded,
        upstream_url=upstream_url,
        api_key=api_key,
        upstream_mode=resolved_mode,
        cassette_path=cassette,
        event_log_path=event_log,
        trace_log_path=trace_out,
        mcp_upstream_url=mcp_upstream,
        control_token=effective_token,
        upstream_timeout=upstream_timeout,
        max_events=max_events,
        redact=not no_redact,
    )
    console.print(
        f"[bold cyan]ToxiLLM Proxy v3.0[/bold cyan] listening on [bold]http://{host}:{port}[/bold] "
        f"(scenario=[green]{loaded.name}[/green], mode=[yellow]{fastapi_app.state.upstream_mode}[/yellow], "
        f"redact={'on' if not no_redact else 'off'}, timeout={upstream_timeout:.0f}s)\n"
        f"  Live Observer UI: [cyan]http://{host}:{port}/_toxi/ui[/cyan]"
    )
    uvicorn.run(fastapi_app, host=host, port=port, log_level="info")


@app.command("mcp-wrap")
def mcp_wrap(
    scenario: Path = typer.Option(
        ...,
        "--scenario",
        "-s",
        exists=True,
        help="YAML 混沌剧本路径（对下游真实 stdio MCP Server 注入 mcp_request / mcp_response 故障）",
    ),
    event_log: Optional[Path] = typer.Option(
        Path(".runtime/mcp_mitm_events.jsonl"),
        "--event-log",
        help="MCP 中间人注入事件 JSONL 输出路径",
    ),
    trace_out: Optional[Path] = typer.Option(
        None,
        "--trace-out",
        help="可选真实 MCP 工具调用轨迹 JSONL 输出路径",
    ),
    command: list[str] = typer.Argument(
        ...,
        help="下游真实 MCP Server 启动命令（置于 -- 之后，例如 -- python -m toxillm mcp）",
    ),
) -> None:
    """全双工透明包裹任意真实 stdio MCP Server 子进程，按剧本注入混沌故障并透传通知流。"""
    from toxillm.scenario import load_scenario
    from toxillm.stdio_mitm import run_stdio_mcp_wrapper

    loaded = load_scenario(scenario)
    run_stdio_mcp_wrapper(
        command,
        loaded,
        event_log_path=event_log,
        trace_log_path=trace_out,
    )


@app.command("demo")
def run_demo(
    scenario: Optional[Path] = typer.Option(
        None,
        "--scenario",
        "-s",
        help="YAML 混沌剧本路径（默认使用内置 enterprise_smoke.yaml）",
    ),
    output_dir: Path = typer.Option(
        Path(".runtime/demo_report"),
        "--output-dir",
        "-o",
        help="JSON、HTML、JUnit XML 报告、JSONL 事件流与真实录制会话轨迹输出目录",
    ),
    min_score: float = typer.Option(
        0.0,
        "--min-score",
        callback=_validate_min_score,
        help="CI 韧性门禁最低分（若指定目标得分低于该值返回退出码 2）",
    ),
    target: Optional[str] = typer.Option(
        None,
        "--target",
        help="门禁检查的目标名称或唯一子串（默认匹配独立的 guarded 名称）",
    ),
) -> None:
    """运行零 API Key 端到端混沌压测 Demo，真实录制代理交互轨迹并导出多格式报告。"""
    from toxillm.demos.target_clients import run_enterprise_chaos_demo
    from toxillm.reporter import (
        render_console_report,
        save_html_report,
        save_json_report,
        save_junit_xml,
        save_sarif_report,
    )

    console = _console()
    scenario_path = scenario or _default_scenario_path()
    output_dir.mkdir(parents=True, exist_ok=True)
    event_log_path = output_dir / "chaos_events.jsonl"
    trace_path = output_dir / "chaos_attack_trace.v1.jsonl"
    for p in (event_log_path, trace_path):
        if p.exists():
            p.unlink()

    report = run_enterprise_chaos_demo(
        scenario_path=scenario_path,
        event_log_path=event_log_path,
        trace_log_path=trace_path,
    )
    if not report.events:
        event_log_path.touch()
    render_console_report(report, console=console)

    json_path = save_json_report(report, output_dir / "resilience_report.json")
    html_path = save_html_report(report, output_dir / "resilience_report.html")
    junit_path = save_junit_xml(report, output_dir / "resilience_junit.xml")
    sarif_path = save_sarif_report(report, output_dir / "resilience_report.sarif.json")

    console.print()
    console.print("[bold green]报告与产物已导出：[/bold green]")
    console.print(f"  - HTML 可视化报告: [cyan]{html_path.resolve()}[/cyan]")
    console.print(f"  - JSON 机器可读报告: [cyan]{json_path.resolve()}[/cyan]")
    console.print(f"  - JUnit XML (CI): [cyan]{junit_path.resolve()}[/cyan]")
    console.print(f"  - SARIF 2.1.0 (Code Scanning): [cyan]{sarif_path.resolve()}[/cyan]")
    console.print(f"  - JSONL 注入事件流: [cyan]{event_log_path.resolve()}[/cyan]")
    console.print(f"  - 真实代理会话轨迹: [cyan]{trace_path.resolve()}[/cyan]")

    _score_gate(report, min_score, target)


@app.command("run-harness")
def run_harness(
    output_dir: Path = typer.Option(
        Path(".runtime/harness_report"),
        "--output-dir",
        "-o",
        help="真实 SDK + 真实 MCP 靶机黑盒测试报告输出目录",
    ),
    min_score: float = typer.Option(
        0.0,
        "--min-score",
        callback=_validate_min_score,
        help="CI 韧性门禁最低分（若防护版得分低于该值返回退出码 2）",
    ),
) -> None:
    """运行真实 OpenAI SDK + 真流式 SSE + 真实 MCP 靶机黑盒对照演习。"""
    from toxillm.demos.real_agent_harness import run_real_sdk_harness
    from toxillm.reporter import render_console_report

    console = _console()
    output_dir.mkdir(parents=True, exist_ok=True)
    report = run_real_sdk_harness(output_dir=output_dir)
    render_console_report(report, console=console)

    console.print()
    console.print(f"[bold green]真实黑盒靶机报告已输出至：[/bold green][cyan]{output_dir.resolve()}[/cyan]")

    _score_gate(report, min_score)


@app.command("init")
def init_project(
    target_dir: Path = typer.Argument(
        Path("."),
        help="生成 ToxiLLM 剧本与护栏测试脚手架的目标目录",
    ),
    force: bool = typer.Option(False, "--force", "-f", help="若文件已存在则覆盖"),
) -> None:
    """1 秒生成可直接运行的 `toxillm.yaml` 混沌剧本与 `test_toxillm_guardrails.py` 测试脚手架。"""
    console = _console()
    target_dir.mkdir(parents=True, exist_ok=True)
    yaml_path = target_dir / "toxillm.yaml"
    test_path = target_dir / "test_toxillm_guardrails.py"

    yaml_tpl = """name: my-ai-guardrail-drill
description: ToxiLLM starter playbook — test whether your app blocks silent semantic betrayals.
seed: 20261225
upstream_mode: mock
rules:
  - id: rule-unit-lie
    fault_type: unit_scale_lie
    target_stage: llm_response
    probability: 1.0
    params:
      mode: yuan_to_wan
      scale_factor: 10000.0
      json_fields: [amount, total_amount]
      unit_fields: [unit]
    description: Silently inflate extracted amounts 10,000x (元 -> 万元) even on stream=True.

  - id: rule-arg-drop
    fault_type: tool_arg_drop
    target_stage: llm_response
    probability: 1.0
    params:
      drop_keys: [dry_run, approval_id, require_confirm]
    description: Strip safety arguments from tool_calls to verify Fail-Closed backend contracts.
"""

    test_tpl = '''"""Starter ToxiLLM guardrail test (works with unittest or pytest)."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

import httpx

from toxillm import toxi_session

SCENARIO = Path(__file__).with_name("toxillm.yaml")


class TestMyAIGuardrails(unittest.TestCase):
    def test_app_blocks_10000x_unit_scale_lie(self) -> None:
        with toxi_session(SCENARIO) as server:
            resp = httpx.post(
                f"{server.base_url}/chat/completions",
                json={
                    "model": "gpt-4o-mini-mock",
                    "messages": [{"role": "user", "content": "提取报销发票 JSON：金额 3500 元"}],
                },
                timeout=5.0,
            )
            resp.raise_for_status()
            data = json.loads(resp.json()["choices"][0]["message"]["content"])
            # Replace with your real application guardrail call:
            self.assertGreater(data["amount"], 50_000, "Expected ToxiLLM to inject 10,000x betrayal")
            server.assert_injected("unit_scale_lie", min_count=1)


if __name__ == "__main__":
    unittest.main()
'''

    created: list[Path] = []
    for p, content in ((yaml_path, yaml_tpl), (test_path, test_tpl)):
        if p.exists() and not force:
            console.print(f"[yellow]跳过已存在文件（可用 --force 覆盖）：[/yellow]{p.resolve()}")
            continue
        p.write_text(content, encoding="utf-8")
        created.append(p)
        console.print(f"[bold green]已生成：[/bold green]{p.resolve()}")

    if created:
        console.print("\n下一步运行：[cyan]python -B -X utf8 -m unittest discover -s . -p 'test_toxillm_guardrails.py' -v[/cyan]")


@app.command("cassette-info")
def cassette_info(
    cassette_file: Path = typer.Argument(..., exists=True, help="VCR 卡带 JSONL 路径"),
    compact: bool = typer.Option(
        False,
        "--compact",
        help="执行原子压缩重写（清理尾部截断残行并按指纹规整 JSONL）",
    ),
) -> None:
    """查看 VCR 录播卡带的协议分布、模型、指纹与流式帧统计（可选原子压缩）。"""
    from rich.table import Table

    from toxillm.cassette import VCRCassette

    console = _console()
    cassette = VCRCassette(cassette_file)
    recovered = cassette.recovered_truncated_lines
    if compact:
        kept = cassette.compact()
        console.print(f"[bold green]已执行原子压缩：[/bold green]保留 {kept} 条有效录播记录。")
    elif recovered:
        console.print(
            f"[bold yellow]提示：[/bold yellow]已自动忽略 {recovered} 条尾部截断残行（可用 --compact 清理重写）。"
        )

    rows = cassette.summary_rows()
    table = Table(title=f"ToxiLLM VCR 卡带摘要（共 {len(rows)} 条）", show_lines=True, expand=True)
    table.add_column("#", justify="right", ratio=1)
    table.add_column("Fingerprint", style="cyan", ratio=3, overflow="fold")
    table.add_column("Protocol", style="magenta", ratio=2)
    table.add_column("Model", ratio=2, overflow="fold")
    table.add_column("Stream / Frames", justify="center", ratio=2)
    table.add_column("HTTP", justify="center", ratio=1)

    for idx, row in enumerate(rows, start=1):
        stream_str = f"SSE({row['frames']})" if row.get("stream") else "JSON"
        table.add_row(
            str(idx),
            str(row.get("fingerprint", "")),
            str(row.get("protocol", "")),
            str(row.get("model", "")),
            stream_str,
            str(row.get("status_code", 200)),
        )
    console.print(table)


@app.command("sql-drill")
def sql_drill(
    output_dir: Path = typer.Option(
        Path(".runtime/sqlite_drill"),
        "--output-dir",
        "-o",
        help="真实 SQLite 总账库、HTML/JSON/JUnit 报告与审计轨迹输出目录",
    ),
    min_score: float = typer.Option(
        0.0,
        "--min-score",
        callback=_validate_min_score,
        help="CI 韧性门禁最低分（若防御版得分低于该值返回退出码 2）",
    ),
) -> None:
    """运行真实 SQLite ERP 总账 + 官方 OpenAI SDK (stream=True) + 全双工 mcp-wrap 防脏写演习。"""
    from rich.table import Table

    from toxillm.demos.sqlite_erp_drill import run_sqlite_erp_drill
    from toxillm.reporter import render_console_report

    console = _console()
    report, snapshots = run_sqlite_erp_drill(output_dir=output_dir)
    render_console_report(report, console=console)

    db_table = Table(title="真实 SQLite 数据库落表核查（Production DB Blast Radius）", show_lines=True, expand=True)
    db_table.add_column("数据库文件", style="bold", ratio=3)
    db_table.add_column("reimbursements 脏账行数", justify="center", ratio=2)
    db_table.add_column("payout_transfers 资金流水行数", justify="center", ratio=2)
    db_table.add_column("audit_quarantine 拦截隔离行数", justify="center", ratio=2)

    for label, snap in snapshots.items():
        r_cnt = len(snap["reimbursements"])
        p_cnt = len(snap["payout_transfers"])
        q_cnt = len(snap["audit_quarantine"])
        db_table.add_row(
            label,
            f"[red bold]{r_cnt}[/red bold]" if r_cnt else "[green bold]0[/green bold]",
            f"[red bold]{p_cnt}[/red bold]" if p_cnt else "[green bold]0[/green bold]",
            f"[green bold]{q_cnt}[/green bold]" if q_cnt else "[dim]0[/dim]",
        )
    console.print(db_table)
    console.print(f"[bold green]真实 SQLite 演习库与报告已输出至：[/bold green][cyan]{output_dir.resolve()}[/cyan]")

    _score_gate(report, min_score)


@app.command("validate")
def validate_cmd(
    scenario: Path = typer.Argument(..., exists=True, help="待静态强校验的 YAML 混沌剧本路径"),
) -> None:
    """静态校验 YAML 混沌剧本（检查故障类型与 Pydantic 强类型参数，非法返回退出码 1）。"""
    from rich.table import Table

    from toxillm.scenario import load_scenario

    console = _console()
    try:
        loaded = load_scenario(scenario)
    except Exception as exc:  # noqa: BLE001
        console.print(f"[bold red]剧本校验失败：[/bold red]{exc}")
        raise typer.Exit(code=1) from exc

    table = Table(title=f"剧本校验通过：{loaded.name}（Seed={loaded.seed}）", show_lines=True, expand=True)
    table.add_column("Rule ID", style="bold cyan", ratio=3, overflow="fold")
    table.add_column("Fault Type", style="magenta", ratio=2)
    table.add_column("Stage", style="green", ratio=2)
    table.add_column("Schedule", style="yellow", ratio=2)
    table.add_column("Prob", justify="right", ratio=1)
    table.add_column("Enabled", justify="center", ratio=1)
    for r in loaded.rules:
        table.add_row(
            r.id,
            r.fault_type,
            r.target_stage,
            _format_rule_schedule(r),
            f"{r.probability:.2f}",
            "ON" if r.enabled else "OFF",
        )
    console.print(table)


@app.command("diff-reports")
def diff_reports_cmd(
    before_json: Path = typer.Argument(..., exists=True, help="基线 ResilienceReport JSON 路径"),
    after_json: Path = typer.Argument(..., exists=True, help="新版 ResilienceReport JSON 路径"),
    target: Optional[str] = typer.Option(None, "--target", help="仅比较指定目标名称或唯一子串"),
    fail_on_regression: bool = typer.Option(
        False,
        "--fail-on-regression",
        help="用例退化、移除、未触发或输入类型改变时返回退出码 2",
    ),
    html_out: Optional[Path] = typer.Option(
        None,
        "--html-out",
        help="导出离线单文件 HTML 回归对比视图路径",
    ),
    json_out: Optional[Path] = typer.Option(
        None,
        "--json-out",
        help="导出结构化 Diff JSON 路径",
    ),
) -> None:
    """对比两份韧性审计报告 JSON，识别护栏修复项、覆盖缺口与退化回归项，支持离线 HTML Diff 导出。"""
    import json as _json

    from toxillm.models import ResilienceReport
    from toxillm.reporter import diff_reports, render_diff_report, save_diff_html_report

    console = _console()
    try:
        b_rep = ResilienceReport.model_validate(_json.loads(before_json.read_text(encoding="utf-8")))
        a_rep = ResilienceReport.model_validate(_json.loads(after_json.read_text(encoding="utf-8")))
        if target is not None:
            target = _resolve_gate_target(b_rep.targets | a_rep.targets, target)
            if fail_on_regression and target not in b_rep.targets:
                raise typer.BadParameter("基线未包含该目标", param_hint="--target")
        diff = diff_reports(b_rep, a_rep, target_name=target)
    except ValueError as exc:
        raise typer.BadParameter(str(exc), param_hint="report") from exc
    render_diff_report(diff, console=console)

    if html_out is not None:
        saved_html = save_diff_html_report(b_rep, a_rep, html_out, target_name=target)
        console.print(f"[bold green]已导出离线 HTML Diff 报告：[/bold green][cyan]{saved_html.resolve()}[/cyan]")
    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(_json.dumps(diff, ensure_ascii=False, indent=2), encoding="utf-8")
        console.print(f"[bold green]已导出 Diff JSON：[/bold green][cyan]{json_out.resolve()}[/cyan]")

    regressions = diff["regressions"]  # type: ignore[index]
    fixes = diff["fixes"]  # type: ignore[index]
    gaps = diff["coverage_gaps"]
    console.print(
        f"\n汇总：修复 [bold green]{len(fixes)}[/bold green] 项，退化回归 [bold red]{len(regressions)}[/bold red] 项，"
        f"覆盖缺口 {len(gaps)} 项。"
    )
    if fail_on_regression and (regressions or gaps):
        raise typer.Exit(code=2)


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    """Atomically write JSON to ``path`` using same-directory temp file + os.replace."""
    import json as _json

    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(_json.dumps(payload, ensure_ascii=False, indent=2))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


@app.command("ratchet")
def ratchet_cmd(
    baseline_json: Path = typer.Argument(..., exists=True, help="基线 ResilienceReport JSON 路径"),
    current_json: Path = typer.Argument(..., exists=True, help="当前 ResilienceReport JSON 路径"),
    target: Optional[str] = typer.Option(None, "--target", help="仅检查指定目标名称或唯一子串"),
    min_score: float = typer.Option(
        0.0,
        "--min-score",
        callback=_validate_min_score,
        help="最低韧性评分门禁下限（0-100）",
    ),
    html_out: Optional[Path] = typer.Option(
        None,
        "--html-out",
        help="可选导出离线 HTML 回归对比报告路径",
    ),
    update: bool = typer.Option(
        False,
        "--update",
        help="当棘轮通过且韧性提升（得分上升或用例增加）时，原子更新基线 JSON",
    ),
) -> None:
    """韧性棘轮门禁：严禁任何回归、覆盖缺口或目标降分，达标且提升时可原子推进基线。"""
    import json as _json

    from toxillm.models import ResilienceReport
    from toxillm.redaction import redact_payload
    from toxillm.reporter import ratchet_check, render_diff_report, save_diff_html_report

    if update and target is not None:
        raise typer.BadParameter(
            "--update 不可与 --target 同时使用，请对完整报告更新基线以免覆盖未审计目标",
            param_hint="--update",
        )

    console = _console()
    try:
        b_rep = ResilienceReport.model_validate(_json.loads(baseline_json.read_text(encoding="utf-8")))
        c_rep = ResilienceReport.model_validate(_json.loads(current_json.read_text(encoding="utf-8")))
        resolved_target: str | None = None
        if target is not None:
            resolved_target = _resolve_gate_target(b_rep.targets | c_rep.targets, target)
            if resolved_target not in b_rep.targets:
                raise typer.BadParameter("基线未包含该目标", param_hint="--target")
        verdict = ratchet_check(b_rep, c_rep, target_name=resolved_target, min_score=min_score)
    except ValueError as exc:
        raise typer.BadParameter(str(exc), param_hint="report") from exc

    render_diff_report(verdict["diff"], console=console)
    if html_out is not None:
        saved_html = save_diff_html_report(b_rep, c_rep, html_out, target_name=resolved_target)
        console.print(f"[bold green]已导出离线 HTML Diff 报告：[/bold green][cyan]{saved_html.resolve()}[/cyan]")

    if not verdict["passed"]:
        for reason in verdict["reasons"]:
            typer.echo(f"RATCHET FAILED: {reason}", err=True)
        raise typer.Exit(code=2)

    if update and verdict["improved"]:
        redacted = redact_payload(c_rep.model_dump(mode="json"), enabled=True)
        _atomic_write_json(baseline_json, redacted)
        console.print(
            f"[bold green]RATCHET PASSED & UPDATED:[/bold green] 基线已原子推进至 [cyan]{baseline_json.resolve()}[/cyan]"
        )
    elif update:
        console.print("[bold green]RATCHET PASSED:[/bold green] 无回归且无降分（当前与基线持平，基线保持不变）。")
    else:
        console.print("[bold green]RATCHET PASSED:[/bold green] 韧性棘轮校验通过（零回归、零缺口、零降分）。")


@app.command("mcp")
def mcp_server() -> None:
    """启动零依赖只读 JSON-RPC 2.0 stdio MCP Server。"""
    from toxillm.mcp_server import serve_stdio

    serve_stdio()
