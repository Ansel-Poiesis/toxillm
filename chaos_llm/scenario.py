"""YAML scenario parser and deterministic seeded chaos scheduling engine."""

from __future__ import annotations

import json
import random
import re
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from chaos_llm.faults import FaultRegistry, default_registry
from chaos_llm.models import ChaosScenario, FaultRule, InjectionEvent, TargetStage


@dataclass(frozen=True)
class MatchContext:
    """Normalized request/message attributes evaluated against ``FaultRule`` selectors."""

    stage: TargetStage
    model: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    tool_name: str = ""
    prompt_text: str = ""

    def normalized_headers(self) -> dict[str, str]:
        return {k.lower(): v for k, v in self.headers.items()}


def load_scenario(
    path: str | Path,
    registry: FaultRegistry | None = None,
) -> ChaosScenario:
    """Load and validate a YAML chaos scenario from disk."""
    reg = registry or default_registry
    file_path = Path(path)
    raw = yaml.safe_load(file_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Scenario YAML must be a mapping: {file_path}")
    scenario = ChaosScenario.model_validate(raw)
    for rule in scenario.rules:
        if not reg.has(rule.fault_type):
            raise ValueError(
                f"Rule '{rule.id}' references unregistered fault_type '{rule.fault_type}'"
            )
    return scenario


def rule_matches(rule: FaultRule, ctx: MatchContext) -> bool:
    """Return True if ``rule`` matches ``ctx`` (before probability sampling)."""
    if not rule.enabled:
        return False
    if rule.target_stage != ctx.stage:
        return False

    if rule.match_model:
        if not ctx.model:
            return False
        if rule.match_model.lower() not in ctx.model.lower():
            try:
                if not re.search(rule.match_model, ctx.model, re.IGNORECASE):
                    return False
            except re.error:
                return False

    if rule.match_header:
        norm = ctx.normalized_headers()
        for key, expected in rule.match_header.items():
            actual = norm.get(key.lower())
            if actual is None or actual != str(expected):
                return False

    if rule.match_tool:
        if not ctx.tool_name:
            return False
        if rule.match_tool != ctx.tool_name:
            try:
                if not re.search(rule.match_tool, ctx.tool_name):
                    return False
            except re.error:
                return False

    if rule.match_prompt_contains:
        if rule.match_prompt_contains.lower() not in ctx.prompt_text.lower():
            return False

    return True


class ChaosEngine:
    """Deterministic chaos rule scheduler and injection audit event recorder."""

    def __init__(
        self,
        scenario: ChaosScenario,
        *,
        registry: FaultRegistry | None = None,
        event_log_path: str | Path | None = None,
    ) -> None:
        self.scenario = scenario
        self.registry = registry or default_registry
        self.event_log_path = Path(event_log_path) if event_log_path else None
        self._lock = threading.RLock()
        self._rng = random.Random(scenario.seed)
        self._events: list[InjectionEvent] = []

        if self.event_log_path is not None:
            self.event_log_path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def rng(self) -> random.Random:
        return self._rng

    def reset(self, *, seed: int | None = None, clear_events: bool = True) -> None:
        """Reset deterministic RNG state and optionally clear recorded events."""
        with self._lock:
            target_seed = self.scenario.seed if seed is None else seed
            self.scenario.seed = target_seed
            self._rng = random.Random(target_seed)
            if clear_events:
                self._events.clear()

    def select_rules(self, ctx: MatchContext) -> list[FaultRule]:
        """Select matching rules for ``ctx`` using deterministic seeded probability draws."""
        selected: list[FaultRule] = []
        with self._lock:
            for rule in self.scenario.rules:
                if not rule_matches(rule, ctx):
                    continue
                if rule.probability <= 0.0:
                    continue
                if rule.probability >= 1.0 or self._rng.random() < rule.probability:
                    selected.append(rule)
        return selected

    def add_or_replace_rule(self, rule: FaultRule) -> FaultRule:
        """Dynamically insert or update a rule in the active scenario."""
        if not self.registry.has(rule.fault_type):
            raise KeyError(f"Unknown fault_type: {rule.fault_type}")
        with self._lock:
            for idx, existing in enumerate(self.scenario.rules):
                if existing.id == rule.id:
                    self.scenario.rules[idx] = rule
                    return rule
            self.scenario.rules.append(rule)
        return rule

    def record_event(self, event: InjectionEvent) -> InjectionEvent:
        """Record an injection audit event in memory and append to JSONL if configured."""
        with self._lock:
            self._events.append(event)
            if self.event_log_path is not None:
                line = json.dumps(event.model_dump(mode="json"), ensure_ascii=False)
                with self.event_log_path.open("a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
        return event

    def list_events(
        self,
        *,
        fault_type: str | None = None,
        limit: int | None = None,
    ) -> list[InjectionEvent]:
        """Return recorded audit events filtered optionally by fault_type and tail limit."""
        with self._lock:
            items = list(self._events)
        if fault_type:
            items = [e for e in items if e.fault_type == fault_type]
        if limit is not None and limit > 0:
            items = items[-limit:]
        return items
