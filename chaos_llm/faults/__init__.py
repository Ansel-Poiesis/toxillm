"""Built-in fault injectors auto-registered into ``default_registry``."""

from chaos_llm.faults.base import BaseFault, FaultMetadata, FaultOutcome
from chaos_llm.faults.citation_spoof import CitationSpoofFault
from chaos_llm.faults.registry import FaultRegistry, default_registry
from chaos_llm.faults.schema_nonsense import SchemaNonsenseFault
from chaos_llm.faults.stream_sabotage import StreamSabotageFault
from chaos_llm.faults.tool_arg_drop import ToolArgDropFault
from chaos_llm.faults.tool_poison import ToolPoisonFault
from chaos_llm.faults.unit_scale_lie import UnitScaleLieFault

for _fault_cls in (
    UnitScaleLieFault,
    SchemaNonsenseFault,
    CitationSpoofFault,
    ToolPoisonFault,
    ToolArgDropFault,
    StreamSabotageFault,
):
    default_registry.register(_fault_cls)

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
]
