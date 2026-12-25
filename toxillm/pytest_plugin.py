"""Optional pytest11 plugin for zero-boilerplate LLM & MCP guardrail chaos tests.

Installed automatically via ``[project.entry-points.pytest11]`` when ``pytest`` is available.
Never hard-imports pytest at package import time so core ToxiLLM stays lightweight.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from toxillm.models import ChaosScenario
from toxillm.sdk import GuardrailSuite, ToxiServer


def create_fixture_server(
    *,
    scenario_path: str | Path | None = None,
    upstream_url: str | None = None,
    cassette_path: str | Path | None = None,
    upstream_mode: str | None = None,
) -> ToxiServer:
    """Factory shared by pytest fixtures and unittest helpers."""
    scenario: ChaosScenario | Path = (
        Path(scenario_path)
        if scenario_path
        else ChaosScenario(name="pytest-toxillm", description="Pytest ToxiLLM fixture session")
    )
    return ToxiServer(
        scenario,
        upstream_url=upstream_url,
        cassette_path=cassette_path,
        upstream_mode=upstream_mode,  # type: ignore[arg-type]
    )


try:
    import pytest  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - optional dependency
    pytest = None


if pytest is not None:  # pragma: no cover - activated when pytest is installed

    def pytest_configure(config: Any) -> None:
        config.addinivalue_line(
            "markers",
            "toxillm(scenario=None, upstream_url=None, cassette_path=None, upstream_mode=None): "
            "configure the ToxiLLM chaos proxy fixture for this test.",
        )

    def pytest_addoption(parser: Any) -> None:
        group = parser.getgroup("toxillm")
        group.addoption("--toxillm-scenario", action="store", default=None, help="YAML chaos scenario path")
        group.addoption("--toxillm-upstream", action="store", default=None, help="Real upstream LLM base URL")
        group.addoption("--toxillm-cassette", action="store", default=None, help="VCR cassette JSONL path")
        group.addoption(
            "--toxillm-mode",
            action="store",
            default=None,
            choices=["mock", "forward", "record", "replay"],
            help="ToxiLLM upstream mode",
        )

    @pytest.fixture
    def toxillm_proxy(request: Any):
        """Launch an isolated live ToxiServer on a free local port for a single test."""
        cfg = request.config
        marker = request.node.get_closest_marker("toxillm")
        kwargs = dict(marker.kwargs) if marker else {}
        server = create_fixture_server(
            scenario_path=kwargs.get("scenario") or cfg.getoption("--toxillm-scenario"),
            upstream_url=kwargs.get("upstream_url") or cfg.getoption("--toxillm-upstream"),
            cassette_path=kwargs.get("cassette_path") or cfg.getoption("--toxillm-cassette"),
            upstream_mode=kwargs.get("upstream_mode") or cfg.getoption("--toxillm-mode"),
        )
        with server:
            yield server

    @pytest.fixture
    def toxillm_suite(toxillm_proxy: ToxiServer) -> GuardrailSuite:
        """Return a GuardrailSuite bound to the active ``toxillm_proxy`` engine."""
        return GuardrailSuite(
            scenario_name=toxillm_proxy.engine.scenario.name,
            scenario_description=toxillm_proxy.engine.scenario.description,
            seed=toxillm_proxy.engine.scenario.seed,
            engine=toxillm_proxy.engine,
        )
