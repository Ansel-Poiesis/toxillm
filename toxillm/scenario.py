"""YAML scenario parser, strict rule parameter validator, ReDoS guard, and stateful deterministic chaos scheduler."""

from __future__ import annotations

import json
import logging
import random
import re
import threading
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from toxillm.faults import FaultRegistry, default_registry
from toxillm.models import ChaosScenario, FaultRule, InjectionEvent, TargetStage
from toxillm.redaction import owasp_for_fault, redact_payload, redact_text, validate_safe_regex

logger = logging.getLogger("toxillm.scenario")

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


def _validate_rule_param_regexes(params: dict[str, Any] | None, *, rule_id: str) -> None:
    if not isinstance(params, dict):
        return
    target_tool = params.get("target_tool")
    if isinstance(target_tool, str) and target_tool:
        validate_safe_regex(target_tool, field_name=f"rule '{rule_id}' params.target_tool")


def _validate_rule_selectors(rule: FaultRule) -> None:
    if rule.match_model:
        validate_safe_regex(rule.match_model, field_name=f"rule '{rule.id}' match_model")
    if rule.match_tool:
        validate_safe_regex(rule.match_tool, field_name=f"rule '{rule.id}' match_tool")
    _validate_rule_param_regexes(rule.params, rule_id=rule.id)


def validate_scenario(
    scenario: ChaosScenario,
    registry: FaultRegistry | None = None,
) -> ChaosScenario:
    """Validate that every rule references a registered fault, safe regex selectors, and valid typed params."""
    reg = registry or default_registry
    for rule in scenario.rules:
        if not reg.has(rule.fault_type):
            raise ValueError(
                f"Rule '{rule.id}' references unregistered fault_type '{rule.fault_type}'"
            )
        _validate_rule_selectors(rule)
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
    """Deterministic, stateful chaos rule scheduler with bounded ring buffer, redaction, and live listeners."""

    def __init__(
        self,
        scenario: ChaosScenario,
        *,
        registry: FaultRegistry | None = None,
        event_log_path: str | Path | None = None,
        max_events: int = DEFAULT_MAX_EVENTS,
        redact: bool = True,
    ) -> None:
        self.registry = registry or default_registry
        self.scenario = validate_scenario(scenario, registry=self.registry)
        self.event_log_path = Path(event_log_path) if event_log_path else None
        self._max_events = max(0, int(max_events))
        self.redact = bool(redact)
        self._lock = threading.RLock()
        self._rng = random.Random(scenario.seed)
        # P1-2 fix: maxlen=0 truly retains 0 events instead of unbounded None
        self._events: deque[InjectionEvent] = deque(maxlen=self._max_events)
        self._total_events_recorded: int = 0
        self._rule_match_counts: dict[str, int] = {}
        self._rule_trigger_counts: dict[str, int] = {}
        self._listeners: list[Callable[[InjectionEvent], Any]] = []

        if self.event_log_path is not None:
            self.event_log_path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def rng(self) -> random.Random:
        return self._rng

    def fork_rng(self) -> random.Random:
        """Return an isolated per-call RNG deterministically seeded from the engine RNG."""
        with self._lock:
            seed = self._rng.getrandbits(64)
        return random.Random(seed)

    @property
    def max_events(self) -> int:
        return self._max_events

    @property
    def total_events_recorded(self) -> int:
        with self._lock:
            return self._total_events_recorded

    def add_event_listener(self, callback: Callable[[InjectionEvent], Any]) -> None:
        """Register a callback invoked with each newly recorded InjectionEvent."""
        with self._lock:
            if callback not in self._listeners:
                self._listeners.append(callback)

    def remove_event_listener(self, callback: Callable[[InjectionEvent], Any]) -> None:
        """Unregister a previously added event listener (no-op if not registered)."""
        with self._lock:
            try:
                self._listeners.remove(callback)
            except ValueError:
                pass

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

    def rollback_trigger(self, rule_id: str) -> None:
        """Roll back a trigger-count reservation when a selected rule produced applied=False."""
        with self._lock:
            current = self._rule_trigger_counts.get(rule_id, 0)
            if current > 0:
                self._rule_trigger_counts[rule_id] = current - 1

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
        _validate_rule_selectors(rule)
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
        params: dict[str, Any] | None = None,
        description: str | None = None,
        on_calls: list[int] | None = None,
        after_calls: int | None = None,
        max_triggers: int | None = None,
    ) -> FaultRule | None:
        """Hot-edit a rule's enabled state, probability, params, or schedule without wiping its call counters."""
        with self._lock:
            for idx, existing in enumerate(self.scenario.rules):
                if existing.id == rule_id:
                    updates: dict[str, Any] = {}
                    if enabled is not None:
                        updates["enabled"] = bool(enabled)
                    if probability is not None:
                        updates["probability"] = float(probability)
                    if params is not None:
                        _validate_rule_param_regexes(params, rule_id=existing.id)
                        self.registry.validate_rule_params(existing.fault_type, params, rule_id=existing.id)
                        updates["params"] = dict(params)
                    if description is not None:
                        updates["description"] = str(description)
                    if on_calls is not None:
                        updates["on_calls"] = list(on_calls)
                    if after_calls is not None:
                        updates["after_calls"] = int(after_calls)
                    if max_triggers is not None:
                        updates["max_triggers"] = int(max_triggers)
                    if not updates:
                        return existing
                    merged = existing.model_dump()
                    merged.update(updates)
                    updated = FaultRule.model_validate(merged)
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

    def _enrich_and_redact_event(self, event: InjectionEvent, rule: FaultRule | None) -> InjectionEvent:
        updates: dict[str, Any] = {}
        default_asi, default_mcp, default_sev = owasp_for_fault(event.fault_type)

        if not event.owasp_asi:
            if rule is not None and rule.owasp_asi:
                updates["owasp_asi"] = list(rule.owasp_asi)
            elif default_asi:
                updates["owasp_asi"] = default_asi

        if not event.owasp_mcp:
            if rule is not None and rule.owasp_mcp:
                updates["owasp_mcp"] = list(rule.owasp_mcp)
            elif default_mcp:
                updates["owasp_mcp"] = default_mcp

        if "severity" not in event.model_fields_set and default_sev != event.severity:
            updates["severity"] = default_sev

        if self.redact:
            updates["before_excerpt"] = redact_text(event.before_excerpt, enabled=True)
            updates["after_excerpt"] = redact_text(event.after_excerpt, enabled=True)
            updates["before_full"] = redact_text(event.before_full, enabled=True)
            updates["after_full"] = redact_text(event.after_full, enabled=True)
            updates["summary"] = redact_text(event.summary, enabled=True)
            updates["metadata"] = redact_payload(event.metadata, enabled=True)

        return event.model_copy(update=updates) if updates else event

    def record_event(self, event: InjectionEvent) -> InjectionEvent:
        """Redact, enrich with OWASP tags, record in bounded ring buffer, append to JSONL, and notify listeners."""
        with self._lock:
            matched_rule = next((r for r in self.scenario.rules if r.id == event.rule_id), None)
            final_event = self._enrich_and_redact_event(event, matched_rule)
            self._events.append(final_event)
            self._total_events_recorded += 1
            if self.event_log_path is not None:
                line = json.dumps(final_event.model_dump(mode="json"), ensure_ascii=False)
                with self.event_log_path.open("a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
            listeners = list(self._listeners)

        for callback in listeners:
            try:
                callback(final_event)
            except Exception as exc:  # noqa: BLE001
                logger.debug("ToxiLLM event listener raised %s: %s", type(exc).__name__, exc)

        return final_event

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
