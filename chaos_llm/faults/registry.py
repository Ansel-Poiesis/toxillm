"""Thread-safe plugin registry for ChaosLLM fault injectors."""

from __future__ import annotations

import threading
from typing import Type

from chaos_llm.faults.base import BaseFault, FaultMetadata


class FaultRegistry:
    """Registry mapping declarative ``fault_type`` identifiers to fault injector classes."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._faults: dict[str, Type[BaseFault]] = {}

    def register(self, fault_cls: Type[BaseFault]) -> Type[BaseFault]:
        """Register a ``BaseFault`` subclass under its ``metadata.fault_type``."""
        meta = getattr(fault_cls, "metadata", None)
        if not isinstance(meta, FaultMetadata):
            raise TypeError(f"{fault_cls.__name__} must define a FaultMetadata class attribute")
        with self._lock:
            self._faults[meta.fault_type] = fault_cls
        return fault_cls

    def create(self, fault_type: str) -> BaseFault:
        """Instantiate a registered fault injector by type name."""
        with self._lock:
            cls = self._faults.get(fault_type)
        if cls is None:
            available = ", ".join(sorted(self._faults))
            raise KeyError(f"Unknown fault_type '{fault_type}'. Available: [{available}]")
        return cls()

    def has(self, fault_type: str) -> bool:
        with self._lock:
            return fault_type in self._faults

    def list_metadata(self) -> list[FaultMetadata]:
        """Return metadata for all registered faults sorted by fault_type."""
        with self._lock:
            return [cls.metadata for _, cls in sorted(self._faults.items())]

    def count(self) -> int:
        with self._lock:
            return len(self._faults)


default_registry = FaultRegistry()
