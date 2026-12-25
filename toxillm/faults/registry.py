"""Thread-safe pluggable fault injector registry with cached instances and entry_points discovery."""

from __future__ import annotations

import importlib.metadata
import inspect
import logging
import threading
from typing import Any

from pydantic import ValidationError

from toxillm.faults.base import BaseFault, FaultMetadata

logger = logging.getLogger("toxillm.faults.registry")

PLUGIN_ENTRY_POINT_GROUP = "toxillm.faults"


class FaultRegistry:
    """Registry mapping fault_type names to ``BaseFault`` subclasses with plugin discovery."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._faults: dict[str, type[BaseFault]] = {}
        self._instances: dict[str, BaseFault] = {}
        self._sources: dict[str, str] = {}
        self._plugins_discovered: bool = False
        self.plugin_errors: list[str] = []

    def register(
        self,
        fault_cls: type[BaseFault],
        *,
        source: str = "builtin",
    ) -> type[BaseFault]:
        if not (inspect.isclass(fault_cls) and issubclass(fault_cls, BaseFault)):
            raise TypeError(f"Expected a BaseFault subclass, got {fault_cls!r}")
        fault_type = fault_cls.metadata.fault_type
        with self._lock:
            self._faults[fault_type] = fault_cls
            self._instances.pop(fault_type, None)
            self._sources[fault_type] = source
        return fault_cls

    def discover_plugins(
        self,
        group: str = PLUGIN_ENTRY_POINT_GROUP,
        *,
        force: bool = False,
    ) -> list[str]:
        """Auto-discover third-party fault plugins registered under ``toxillm.faults`` entry points."""
        with self._lock:
            if self._plugins_discovered and not force and group == PLUGIN_ENTRY_POINT_GROUP:
                return []
            if group == PLUGIN_ENTRY_POINT_GROUP:
                self._plugins_discovered = True

        loaded_types: list[str] = []
        try:
            eps = importlib.metadata.entry_points(group=group)
        except Exception as exc:  # noqa: BLE001
            msg = f"Failed to query entry_points(group={group!r}): {exc}"
            logger.warning(msg)
            with self._lock:
                self.plugin_errors.append(msg)
            return loaded_types

        for ep in eps:
            source_label = f"plugin:{ep.name}"
            try:
                target = ep.load()
                if inspect.isclass(target) and issubclass(target, BaseFault):
                    self.register(target, source=source_label)
                    loaded_types.append(target.metadata.fault_type)
                elif callable(target):
                    before = set(self.list_types())
                    target(self)
                    after = set(self.list_types())
                    for new_ft in sorted(after - before):
                        with self._lock:
                            if self._sources.get(new_ft) == "builtin":
                                self._sources[new_ft] = source_label
                        loaded_types.append(new_ft)
                else:
                    raise TypeError(
                        f"Entry point '{ep.name}' resolved to unsupported object {type(target).__name__}"
                    )
            except Exception as exc:  # noqa: BLE001
                msg = f"Failed to load ToxiLLM plugin '{ep.name}' ({ep.value}): {exc}"
                logger.warning(msg)
                with self._lock:
                    self.plugin_errors.append(msg)

        return loaded_types

    def has(self, fault_type: str) -> bool:
        with self._lock:
            return fault_type in self._faults

    def get_source(self, fault_type: str) -> str:
        with self._lock:
            return self._sources.get(fault_type, "unknown")

    def get_class(self, fault_type: str) -> type[BaseFault]:
        with self._lock:
            cls = self._faults.get(fault_type)
        if cls is None:
            available = ", ".join(sorted(self._faults))
            raise KeyError(f"Unknown fault_type '{fault_type}'. Registered: {available}")
        return cls

    def create(self, fault_type: str) -> BaseFault:
        """Instantiate a fresh ``BaseFault`` object."""
        return self.get_class(fault_type)()

    def get_instance(self, fault_type: str) -> BaseFault:
        """Return a thread-safe cached stateless ``BaseFault`` instance for hot-path reuse."""
        with self._lock:
            inst = self._instances.get(fault_type)
            if inst is not None:
                return inst
            cls = self.get_class(fault_type)
            inst = cls()
            self._instances[fault_type] = inst
            return inst

    def validate_rule_params(self, fault_type: str, params: dict[str, Any], *, rule_id: str = "") -> dict[str, Any]:
        cls = self.get_class(fault_type)
        try:
            return cls.validate_params(params)
        except ValidationError as exc:
            prefix = f"Rule '{rule_id}' ({fault_type})" if rule_id else f"Fault '{fault_type}'"
            raise ValueError(f"{prefix} has invalid params: {exc}") from exc

    def list_metadata(self) -> list[FaultMetadata]:
        with self._lock:
            return [cls.metadata for cls in self._faults.values()]

    def list_types(self) -> list[str]:
        with self._lock:
            return list(self._faults.keys())


default_registry = FaultRegistry()
