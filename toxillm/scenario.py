"""YAML scenario parser, strict rule parameter validator, and stateful deterministic chaos scheduler."""

from __future__ import annotations

import json
import random
import re
import threading
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from toxillm.faults import FaultRegistry, default_registry
from toxillm.models import ChaosScenario, FaultRule, InjectionEvent, TargetStage

DEFAULT_MAX_EVENTS = 10_000


@dataclass(frozen=True)
class MatchContext:
    """Normalized request/message attributes evaluated against ``FaultRule`` selectors."""

    stage: TargetStage
    model: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    tool_name: str = ""
    tool_names: tuple[str, ...] = ()
    prompt_text: str = ""
    include_semantic_response_rules: bool = False

    def normalized_headers(self) -> dict[str, str]:
        return {k.lower(): v for k, v in self.headers.items()}

    def all_tool_names(self) -> tuple[str, ...]:
        seen: list[str] = []
        if self.tool_name:
            seen.append(self.tool_name)
        for name in self.tool_names:
            if name and name not in seen:
                seen.append(name)
        return tuple(seen)


def validate_scenario(
    scenario: ChaosScenario,
    registry: FaultRegistry | None = None,
) -> ChaosScenario:
    """Validate that every rule references a registered fault with valid typed params."""
    reg = registry or default_registry
    for rule in scenario.rules:
        if not reg.has(rule.fault_type):
            raise ValueError(
                f"Rule '{rule.id}' references unregistered fault_type '{rule.fault_type}'"
            )
        reg.validate_rule_params(rule.fault_type, rule.params, rule_id=rule.id)
    return scenario


def load_scenario(
    path: str | Path,
    registry: FaultRegistry | None = None,
) -> ChaosScenario:
    """Load and strictly validate a YAML chaos scenario from disk."""
    file_path = Path(path)
    raw = yaml.safe_load(file_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Scenario YAML must be a mapping: {file_path}")
    scenario = ChaosScenario.model_validate(raw)
    return validate_scenario(scenario, registry=registry)


def _stage_matches(
    rule: FaultRule,
    ctx: MatchContext,
    registry: FaultRegistry,
) -> bool:
    if rule.target_stage == ctx.stage:
        return True
    # Allow semantic llm_response rules to also fire automatically on streaming LLM requests
    if (
        ctx.stage == "llm_stream"
        and ctx.include_semantic_response_rules
        and rule.target_stage == "llm_response"
    ):
        fault_cls = registry.get_class(rule.fault_type)
        if fault_cls.metadata.supports_streaming_semantics:
            return True
    # Allow http_error/latency transport rules configured on llm_response to fire on stream pre-check too
    if (
        ctx.stage == "llm_stream"
        and rule.target_stage == "llm_response"
        and rule.fault_type == "stream_sabotage"
        and rule.params.get("mode") in ("http_error", "latency_spike")
    ):
        return True
    return False


def rule_matches(
    rule: FaultRule,
    ctx: MatchContext,
    *,
    registry: FaultRegistry | None = None,
) -> bool:
    """Return True if ``rule`` matches ``ctx`` (before sequence & probability gates)."""
    reg = registry or default_registry
    if not rule.enabled:
        return False
    if not _stage_matches(rule, ctx, reg):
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
        candidates = ctx.all_tool_names()
        if not candidates:
            return False
        matched_any = False
        for candidate in candidates:
            if rule.match_tool == candidate:
                matched_any = True
                break
            try:
                if re.search(rule.match_tool, candidate):
                    matched_any = True
                    break
            except re.error:
                continue
        if not matched_any:
            return False

    if rule.match_prompt_contains:
        if rule.match_prompt_contains.lower() not in ctx.prompt_text.lower():
            return False

    return True


class ChaosEngine:
    """Deterministic, stateful chaos rule scheduler with bounded in-memory audit ring buffer."""

    def __init__(
        self,
        scenario: ChaosScenario,
        *,
        registry: FaultRegistry | None = None,
        event_log_path: str | Path | None = None,
        max_events: int = DEFAULT_MAX_EVENTS,
    ) -> None:
        self.registry = registry or default_registry
        self.scenario = validate_scenario(scenario, registry=self.registry)
        self.event_log_path = Path(event_log_path) if event_log_path else None
        self._max_events = max(0, int(max_events))
        self._lock = threading.RLock()
        self._rng = random.Random(scenario.seed)
        self._events: deque[InjectionEvent] = deque(maxlen=self._max_events or None)
        self._total_events_recorded: int = 0
        self._rule_match_counts: dict[str, int] = {}
        self._rule_trigger_counts: dict[str, int] = {}

        if self.event_log_path is not None:
            self.event_log_path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def rng(self) -> random.Random:
        return self._rng

    @property
    def max_events(self) -> int:
        return self._max_events

    @property
    def total_events_recorded(self) -> int:
        with self._lock:
            return self._total_events_recorded

    def rule_stats(self) -> dict[str, dict[str, int]]:
        """Return per-rule matched and triggered call counts for observability and testing."""
        with self._lock:
            return {
                r.id: {
                    "matched_calls": self._rule_match_counts.get(r.id, 0),
                    "triggered_calls": self._rule_trigger_counts.get(r.id, 0),
                }
                for r in self.scenario.rules
            }

    def reset(
        self,
        *,
        seed: int | None = None,
        clear_events: bool = True,
        reset_counters: bool = True,
    ) -> None:
        """Reset deterministic RNG state, optionally clearing recorded events and sequence counters."""
        with self._lock:
            target_seed = self.scenario.seed if seed is None else seed
            self.scenario.seed = target_seed
            self._rng = random.Random(target_seed)
            if clear_events:
                self._events.clear()
                self._total_events_recorded = 0
            if reset_counters:
                self._rule_match_counts.clear()
                self._rule_trigger_counts.clear()

    def select_rules(
        self,
        ctx: MatchContext,
        *,
        exclude_rule_ids: set[str] | frozenset[str] | None = None,
        only_tool_rules: bool = False,
    ) -> list[FaultRule]:
        """Select matching rules using stateful sequence counters and seeded probability draws."""
        selected: list[FaultRule] = []
        with self._lock:
            for rule in self.scenario.rules:
                if exclude_rule_ids and rule.id in exclude_rule_ids:
                    continue
                if only_tool_rules and not rule.match_tool:
                    continue
                if not rule_matches(rule, ctx, registry=self.registry):
                    continue

                call_num = self._rule_match_counts.get(rule.id, 0) + 1
                self._rule_match_counts[rule.id] = call_num

                if rule.max_triggers is not None:
                    if self._rule_trigger_counts.get(rule.id, 0) >= rule.max_triggers:
                        continue
                if rule.after_calls is not None and call_num <= rule.after_calls:
                    continue
                if rule.on_calls is not None and call_num not in rule.on_calls:
                    continue
                if rule.probability <= 0.0:
                    continue

                if rule.probability >= 1.0 or self._rng.random() < rule.probability:
                    self._rule_trigger_counts[rule.id] = self._rule_trigger_counts.get(rule.id, 0) + 1
                    selected.append(rule)
        return selected

    def add_or_replace_rule(self, rule: FaultRule) -> FaultRule:
        """Dynamically insert or update a validated rule in the active scenario."""
        if not self.registry.has(rule.fault_type):
            raise KeyError(f"Unknown fault_type: {rule.fault_type}")
        self.registry.validate_rule_params(rule.fault_type, rule.params, rule_id=rule.id)
        with self._lock:
            self._rule_match_counts.pop(rule.id, None)
            self._rule_trigger_counts.pop(rule.id, None)
            for idx, existing in enumerate(self.scenario.rules):
                if existing.id == rule.id:
                    self.scenario.rules[idx] = rule
                    return rule
            self.scenario.rules.append(rule)
        return rule

    def set_rule_state(
        self,
        rule_id: str,
        *,
        enabled: bool | None = None,
        probability: float | None = None,
    ) -> FaultRule | None:
        """Toggle a rule's enabled state or probability live without wiping its call counters."""
        with self._lock:
            for idx, existing in enumerate(self.scenario.rules):
                if existing.id == rule_id:
                    updates: dict[str, Any] = {}
                    if enabled is not None:
                        updates["enabled"] = bool(enabled)
                    if probability is not None:
                        updates["probability"] = float(probability)
                    updated = existing.model_copy(update=updates) if updates else existing
                    self.scenario.rules[idx] = updated
                    return updated
        return None

    def remove_rule(self, rule_id: str) -> bool:
        """Remove a rule by id; return True if found."""
        with self._lock:
            before = len(self.scenario.rules)
            self.scenario.rules = [r for r in self.scenario.rules if r.id != rule_id]
            self._rule_match_counts.pop(rule_id, None)
            self._rule_trigger_counts.pop(rule_id, None)
            return len(self.scenario.rules) < before

    def record_event(self, event: InjectionEvent) -> InjectionEvent:
        """Record an injection audit event in bounded ring buffer and append to JSONL if configured."""
        with self._lock:
            self._events.append(event)
            self._total_events_recorded += 1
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
