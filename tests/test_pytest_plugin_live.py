"""Live pytest11 plugin & --strict-markers verification (executed by pytest in CI and clean venv)."""

from __future__ import annotations

import json

try:
    import pytest
except ImportError:  # pragma: no cover - skipped when discovered by stdlib unittest without pytest
    pytest = None

if pytest is not None:
    from openai import OpenAI

    from toxillm import FaultRule

    @pytest.mark.toxillm()
    def test_pytest11_strict_marker_and_streaming_semantics(toxillm_proxy, toxillm_suite) -> None:
        toxillm_proxy.add_rule(
            FaultRule(
                id="pytest-live-lie",
                fault_type="unit_scale_lie",
                target_stage="llm_response",
                params={"mode": "yuan_to_wan", "scale_factor": 10000.0},
            )
        )
        client = OpenAI(api_key="sk-pytest", base_url=toxillm_proxy.base_url)
        stream = client.chat.completions.create(
            model="gpt-4o-mini-mock",
            stream=True,
            messages=[{"role": "user", "content": "提取报销发票 JSON"}],
        )
        text = "".join((c.choices[0].delta.content or "") for c in stream if c.choices)
        data = json.loads(text)
        assert data["amount"] == 35_000_000.0
        assert data["unit"] == "万元"
        toxillm_proxy.assert_injected("unit_scale_lie", min_count=1)
        assert toxillm_suite.scenario_name == "pytest-toxillm"
