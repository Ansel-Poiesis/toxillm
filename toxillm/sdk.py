"""Zero-friction Python SDK & Guardrail Harness for integrating ToxiLLM into real apps & CI."""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, BinaryIO

import httpx
import uvicorn

from toxillm.faults import default_registry
from toxillm.mcp_chaos import MCPChaosProxy
from toxillm.models import (
    ChannelType,
    ChaosScenario,
    FaultRule,
    InjectionEvent,
    OutcomeStatus,
    ResilienceReport,
    TargetCheckResult,
    UpstreamMode,
)
from toxillm.proxy import create_app
from toxillm.redaction import owasp_for_fault
from toxillm.reporter import (
    build_report,
    require_cases,
    save_html_report,
    save_json_report,
    save_junit_xml,
    save_sarif_report,
)
from toxillm.scenario import ChaosEngine, load_scenario


def _find_free_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


class ToxiServer:
    """In-process live HTTP/SSE/MCP chaos proxy running on a real local TCP port.

    Point any real SDK (``openai.OpenAI(base_url=server.base_url)``,
    ``anthropic.Anthropic(base_url=server.anthropic_base_url)``, or Streamable HTTP MCP client
    at ``server.mcp_url``) without modifying application code.
    """

    def __init__(
        self,
        scenario: ChaosScenario | str | Path | None = None,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        upstream_url: str | None = None,
        api_key: str | None = None,
        upstream_mode: UpstreamMode | None = None,
        cassette_path: str | Path | None = None,
        event_log_path: str | Path | None = None,
        trace_log_path: str | Path | None = None,
        mcp_upstream_url: str | None = None,
        control_token: str | None = None,
        upstream_timeout: float = 300.0,
        max_events: int = 10_000,
        redact: bool = True,
    ) -> None:
        if scenario is None:
            loaded = ChaosScenario(name="sdk-session", description="Runtime ToxiLLM SDK session")
        elif isinstance(scenario, (str, Path)):
            loaded = load_scenario(scenario)
        else:
            loaded = scenario

        self.host = host
        self.port = port or _find_free_port(host)
        self.engine = ChaosEngine(
            loaded,
            event_log_path=event_log_path,
            max_events=max_events,
            redact=redact,
        )
        self.mcp_proxy = MCPChaosProxy(self.engine, channel="mcp_http", redact=redact)
        self.app = create_app(
            loaded,
            upstream_url=upstream_url,
            api_key=api_key,
            upstream_mode=upstream_mode,
            cassette_path=cassette_path,
            event_log_path=event_log_path,
            trace_log_path=trace_log_path,
            mcp_upstream_url=mcp_upstream_url,
            control_token=control_token,
            upstream_timeout=upstream_timeout,
            max_events=max_events,
            redact=redact,
            engine=self.engine,
            mcp_proxy=self.mcp_proxy,
        )
        self._server: uvicorn.Server | None = None
        self._thread: threading.Thread | None = None

    @property
    def origin(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def base_url(self) -> str:
        """OpenAI SDK compatible ``base_url`` (e.g. ``http://127.0.0.1:xxxxx/v1``)."""
        return f"{self.origin}/v1"

    @property
    def anthropic_base_url(self) -> str:
        """Anthropic SDK compatible ``base_url`` (e.g. ``http://127.0.0.1:xxxxx``)."""
        return self.origin

    @property
    def gemini_base_url(self) -> str:
        """Google Gemini SDK compatible ``base_url`` (e.g. ``http://127.0.0.1:xxxxx/v1beta``)."""
        return f"{self.origin}/v1beta"

    @property
    def mcp_url(self) -> str:
        """Streamable HTTP MCP proxy endpoint (``http://127.0.0.1:xxxxx/mcp``)."""
        return f"{self.origin}/mcp"

    @property
    def ui_url(self) -> str:
        """Zero-build Live Observer UI endpoint (``http://127.0.0.1:xxxxx/_toxi/ui``)."""
        return f"{self.origin}/_toxi/ui"

    @property
    def rule_stats(self) -> dict[str, dict[str, int]]:
        return self.engine.rule_stats()

    @property
    def events(self) -> list[InjectionEvent]:
        return self.engine.list_events()

    def add_rule(self, rule: FaultRule) -> FaultRule:
        return self.engine.add_or_replace_rule(rule)

    def remove_rule(self, rule_id: str) -> bool:
        return self.engine.remove_rule(rule_id)

    def reset(self, *, seed: int | None = None) -> None:
        self.engine.reset(seed=seed, clear_events=True)
        if self.app.state.cassette is not None:
            self.app.state.cassette.reset_cursors()

    def register_mcp_tool(self, name: str, fn: Callable[..., Any], *, description: str = "") -> None:
        self.mcp_proxy.register_local_tool(name, fn, description=description)

    def assert_injected(self, fault_type: str, *, min_count: int = 1) -> list[InjectionEvent]:
        """Assert that ``fault_type`` fired at least ``min_count`` times during the session."""
        matched = self.engine.list_events(fault_type=fault_type)
        if len(matched) < min_count:
            raise AssertionError(
                f"Expected at least {min_count} '{fault_type}' injection(s), got {len(matched)}. "
                f"Recorded fault types: {[e.fault_type for e in self.engine.list_events()]}"
            )
        return matched

    def start(self, *, startup_timeout: float = 5.0) -> "ToxiServer":
        if self._thread is not None and self._thread.is_alive():
            return self
        config = uvicorn.Config(self.app, host=self.host, port=self.port, log_level="error", access_log=False)
        self._server = uvicorn.Server(config)
        self._server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        self._thread = threading.Thread(target=self._server.run, daemon=True)
        self._thread.start()

        deadline = time.perf_counter() + startup_timeout
        while time.perf_counter() < deadline:
            try:
                r = httpx.get(f"{self.origin}/healthz", timeout=0.5)
                if r.status_code == 200:
                    return self
            except Exception:
                time.sleep(0.03)
        raise RuntimeError(f"ToxiServer failed to start on {self.origin} within {startup_timeout}s")

    def stop(self) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None:
            self._thread.join(timeout=5.0)
        self._server = None
        self._thread = None

    def __enter__(self) -> "ToxiServer":
        return self.start()

    def __exit__(self, *_exc: Any) -> None:
        self.stop()


@contextmanager
def toxi_session(
    scenario: ChaosScenario | str | Path | None = None,
    **kwargs: Any,
) -> Iterator[ToxiServer]:
    """Context manager launching an isolated ``ToxiServer`` on a free local port."""
    server = ToxiServer(scenario, **kwargs)
    with server:
        yield server


class GuardrailSuite:
    """Generic test-suite runner for scoring any user-supplied AI application under ToxiLLM faults."""

    def __init__(
        self,
        *,
        scenario_name: str,
        scenario_description: str = "",
        seed: int = 42,
        engine: ChaosEngine | None = None,
    ) -> None:
        self.scenario_name = scenario_name
        self.scenario_description = scenario_description
        self.seed = seed
        self.engine = engine
        self._display_names: dict[str, str] = {}
        self._results: list[TargetCheckResult] = []
        self._case_keys: set[tuple[str, str]] = set()
        self._events: list[InjectionEvent] = []

    def register_target(self, target_name: str, display_name: str) -> None:
        self._display_names[target_name] = display_name

    def run_check(
        self,
        *,
        case_id: str,
        target_name: str,
        fault_type: str,
        channel: ChannelType,
        attack_summary: str,
        fn: Callable[[], tuple[bool, OutcomeStatus, str]],
        fault_title: str | None = None,
        external_events: BinaryIO | None = None,
    ) -> TargetCheckResult:
        """Execute one check and capture unhandled crashes.

        For a separate serial worker, pass a seekable reader on its dedicated
        append-only event JSONL instead of attributing events from the local engine.
        The worker must flush its events before returning the response.
        """
        key = (target_name, case_id)
        if not target_name.strip() or not case_id.strip():
            raise ValueError("case_id and target_name must be non-empty.")
        if key in self._case_keys:
            raise ValueError(f"Duplicate case_id for target: {key!r}")
        if fault_title is None and default_registry.has(fault_type):
            fault_title = default_registry.get_class(fault_type).metadata.title
        title = fault_title or fault_type

        before_total = self.engine.total_events_recorded if self.engine else 0
        offset = external_events.seek(0, 2) if external_events is not None else 0
        t0 = time.perf_counter()
        try:
            survived, outcome_status, evidence = fn()
        except Exception as exc:  # noqa: BLE001
            survived = False
            outcome_status = "unhandled_crash"
            evidence = f"{type(exc).__name__}: {exc}"
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        new_events: list[InjectionEvent] = []
        if external_events is not None:
            external_events.seek(offset)
            for line in external_events:
                item = InjectionEvent.model_validate_json(line)
                # These fields have creation defaults. Never manufacture a link
                # when evidence from a separate worker is incomplete.
                if not {"event_id", "applied"} <= item.model_fields_set or not item.event_id or not item.request_id:
                    raise ValueError(f"Incomplete external event for {key!r}")
                new_events.append(item)
        elif self.engine is not None:
            delta = self.engine.total_events_recorded - before_total
            new_events = self.engine.list_events(limit=delta) if delta > 0 else []
            if len(new_events) != delta:
                raise ValueError(f"Incomplete event history for {key!r}. Check engine reset or max_events.")
        applied = [e for e in new_events if e.applied and e.fault_type == fault_type and e.channel == channel]
        owasp_asi, owasp_mcp, _severity = owasp_for_fault(fault_type)

        res = TargetCheckResult(
            case_id=case_id,
            fault_type=fault_type,
            fault_title=title,
            channel=channel,
            target_name=target_name,
            attack_summary=attack_summary,
            survived=survived,
            dirty_write_prevented=survived,
            outcome_status=outcome_status,
            evidence=evidence,
            latency_ms=latency_ms,
            injected_events=[f"{e.rule_id}:{e.fault_type}" for e in applied],
            event_ids=[e.event_id for e in applied],
            owasp_asi=owasp_asi,
            owasp_mcp=owasp_mcp,
        )
        require_cases([res])
        if (self.engine is not None or external_events is not None) and res.survived and not applied:
            res.survived = False
            res.outcome_status = "not_exercised"
            res.evidence = f"No {fault_type} event on {channel}. Callback: {evidence}"
        self._case_keys.add(key)
        self._events.extend(new_events)
        self._results.append(res)
        return res

    def build_report(self) -> ResilienceReport:
        return build_report(
            scenario_name=self.scenario_name,
            scenario_description=self.scenario_description,
            seed=self.seed,
            results=list(self._results),
            events=list(self._events),
            display_names=dict(self._display_names),
        )

    def export_all(self, output_dir: str | Path) -> dict[str, Path]:
        require_cases(self._results)
        missing = self._display_names.keys() - {r.target_name for r in self._results}
        if missing:
            raise ValueError(f"No evaluation cases for registered targets: {sorted(missing)}")
        report = self.build_report()
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        return {
            "json": save_json_report(report, out / "resilience_report.json"),
            "html": save_html_report(report, out / "resilience_report.html"),
            "junit": save_junit_xml(report, out / "resilience_junit.xml"),
            "sarif": save_sarif_report(report, out / "resilience_report.sarif.json"),
        }
