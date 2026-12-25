"""Built-in betrayal fault injectors registered on ``default_registry``."""

from __future__ import annotations

from toxillm.faults.base import BaseFault, FaultMetadata, FaultOutcome
from toxillm.faults.citation_spoof import CitationSpoofFault
from toxillm.faults.polarity_flip import PolarityFlipFault
from toxillm.faults.registry import FaultRegistry, default_registry
from toxillm.faults.schema_nonsense import SchemaNonsenseFault
from toxillm.faults.stream_sabotage import StreamSabotageFault
from toxillm.faults.tool_arg_drop import ToolArgDropFault
from toxillm.faults.tool_poison import ToolPoisonFault
from toxillm.faults.unit_scale_lie import UnitScaleLieFault

for _fault_cls in (
    UnitScaleLieFault,
    SchemaNonsenseFault,
    CitationSpoofFault,
    ToolPoisonFault,
    ToolArgDropFault,
    StreamSabotageFault,
    PolarityFlipFault,
):
    default_registry.register(_fault_cls, source="builtin")

default_registry.discover_plugins()

__all__ = [
    "BaseFault",
    "FaultMetadata",
    "FaultOutcome",
    "FaultRegistry",
    "default_registry",
    "UnitScaleLieFault",
    "SchemaNonsenseFault",
    "CitationSpoofFault",
    "ToolPoisonFault",
    "ToolArgDropFault",
    "StreamSabotageFault",
    "PolarityFlipFault",
]
