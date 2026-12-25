"""Thread-safe pluggable fault injector registry with strict parameter validation."""

from __future__ import annotations

import threading
from typing import Any

from pydantic import ValidationError

from toxillm.faults.base import BaseFault, FaultMetadata


class FaultRegistry:
    """Registry mapping fault_type names to ``BaseFault`` subclasses."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._faults: dict[str, type[BaseFault]] = {}

    def register(self, fault_cls: type[BaseFault]) -> type[BaseFault]:
        fault_type = fault_cls.metadata.fault_type
        with self._lock:
            self._faults[fault_type] = fault_cls
        return fault_cls

    def has(self, fault_type: str) -> bool:
        with self._lock:
            return fault_type in self._faults

    def get_class(self, fault_type: str) -> type[BaseFault]:
        with self._lock:
            cls = self._faults.get(fault_type)
        if cls is None:
            available = ", ".join(sorted(self._faults))
            raise KeyError(f"Unknown fault_type '{fault_type}'. Registered: {available}")
        return cls

    def create(self, fault_type: str) -> BaseFault:
        return self.get_class(fault_type)()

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
