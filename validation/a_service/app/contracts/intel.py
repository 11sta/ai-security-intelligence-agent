"""Compatibility alias; the implementation lives in pipeline.neutral.intel."""

import sys

from pipeline.neutral import intel as _implementation
from pipeline.neutral.intel import (
    CONTRACT_VERSION,
    AffectedProduct,
    ContractModel,
    IdentifierInput,
    Metric,
    ParsedIntelItem,
    RawIntelItem,
    Reference,
)

__all__ = [
    "CONTRACT_VERSION",
    "AffectedProduct",
    "ContractModel",
    "IdentifierInput",
    "Metric",
    "ParsedIntelItem",
    "RawIntelItem",
    "Reference",
]

# Keep private attributes and monkeypatches on historical paths on the same module.
sys.modules[__name__] = _implementation
