"""Typer CLI entry point for ChaosLLM (`list-faults`, `proxy`, `demo`)."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
import uvicorn
from rich.console import Console
from rich.table import Table

from chaos_llm.faults import default_registry
from chaos_llm.models import ChaosScenario
from chaos_llm.proxy import create_app
from chaos_llm.reporter import render_console_report, save_html_report, save_json_report
from chaos_llm.scenario import load_scenario

app = typer.Typer(
    name="chaos-llm",
    help="ChaosLLM — 面向企业 AI 应用与 MCP 系统的幻觉混沌猴子（OpenAI/MCP 故障注入与韧性审计）。",
    no_args_is_help=True,
)
console = Console()


def _default_scenario_path() -> Path:
    return Path(__file__).resolve().parent.parent / "examples" / "scenarios" / "enterprise_smoke.yaml"


@app.command("list-faults")
def list_faults() -> None:
    """列出全部已注册的语义与协议混沌故障注入器。"""
    table = Table(
        title="ChaosLLM 内置故障注入器清单（Registered Faults）",
        show_lines=True,
        expand=True,
    )
    table.add_column("Fault Type", style="bold cyan", ratio=2, overflow="fold")
    table.add_column("名称 / 类别", style="bold", ratio=2, overflow="fold")
    table.add_column("支持阶段", style="green", ratio=2, overflow="fold")
    table.add_column("机制说明", ratio=5, overflow="fold")

    for meta in default_registry.list_metadata():
        table.add_row(
            meta.fault_type,
            f"{meta.title}\n[magenta]{meta.category}[/magenta]",
            ", ".join(meta.supported_stages),
            meta.description,
        )
    console.print(table)


@app.command("proxy")
def run_proxy(
    scenario: Optional[Path] = typer.Option(
        None,
        "--scenario",
        "-s",
        help="YAML 混沌剧本路径（默认使用内置 enterprise_smoke.yaml）",
    ),
    host: str = typer.Option("127.0.0.1", "--host", help="监听地址"),
    port: int = typer.Option(8787, "--port", "-p", help="监听端口"),
    upstream_url: Optional[str] = typer.Option(
        None,
        "--upstream-url",
        help="可选真实上游 OpenAI 兼容地址（留空则启用零 Key 内置 Mock Upstream）",
    ),
    api_key: Optional[str] = typer.Option(
        None,
        "--api-key",
        envvar="OPENAI_API_KEY",
        help="转发真实上游时使用的 Bearer API Key",
    ),
    event_log: Optional[Path] = typer.Option(
        Path(".runtime/chaos_events.jsonl"),
        "--event-log",
        help="注入事件 JSONL 审计输出路径",
    ),
) -> None:
    """启动 OpenAI 兼容混沌反向代理服务与 /_chaos/* 控制面。"""
    scenario_path = scenario or _default_scenario_path()
    if scenario_path.exists():
        loaded = load_scenario(scenario_path)
    else:
        loaded = ChaosScenario(name="default-empty", description="Empty runtime scenario")

    if upstream_url:
        loaded.upstream_mode = "forward"

    fastapi_app = create_app(
        loaded,
        upstream_url=upstream_url,
        api_key=api_key,
        event_log_path=event_log,
    )
    console.print(
        f"[bold cyan]ChaosLLM Proxy[/bold cyan] starting on [bold]http://{host}:{port}[/bold] "
        f"(scenario=[green]{loaded.name}[/green], mode=[yellow]{'forward' if upstream_url else loaded.upstream_mode}[/yellow])"
    )
    uvicorn.run(fastapi_app, host=host, port=port, log_level="info")


@app.command("demo")
def run_demo(
    scenario: Optional[Path] = typer.Option(
        None,
        "--scenario",
        "-s",
        help="YAML 混沌剧本路径（默认使用 examples/scenarios/enterprise_smoke.yaml）",
    ),
    output_dir: Path = typer.Option(
        Path(".runtime/demo_report"),
        "--output-dir",
        "-o",
        help="JSON、HTML 报告与 JSONL 事件日志输出目录",
    ),
) -> None:
    """运行零 API Key 端到端混沌压测 Demo，对比脆弱版 vs 防护版企业报销客户端。"""
    from examples.target_clients import run_enterprise_chaos_demo

    scenario_path = scenario or _default_scenario_path()
    output_dir.mkdir(parents=True, exist_ok=True)
    event_log_path = output_dir / "chaos_events.jsonl"
    if event_log_path.exists():
        event_log_path.unlink()

    report = run_enterprise_chaos_demo(
        scenario_path=scenario_path,
        event_log_path=event_log_path,
    )
    render_console_report(report, console=console)

    json_path = save_json_report(report, output_dir / "resilience_report.json")
    html_path = save_html_report(report, output_dir / "resilience_report.html")

    console.print()
    console.print(f"[bold green]报告已导出：[/bold green]")
    console.print(f"  - HTML 可视化报告: [cyan]{html_path.resolve()}[/cyan]")
    console.print(f"  - JSON 机器可读报告: [cyan]{json_path.resolve()}[/cyan]")
    console.print(f"  - JSONL 注入事件流: [cyan]{event_log_path.resolve()}[/cyan]")
