"""Compatibility alias for :mod:`pipeline.relevance.registry`."""

import sys

from pipeline.relevance import registry as _implementation
from pipeline.relevance.registry import (
    AIProductDefinition,
    AIProductRegistry,
    PackageIdentity,
    PrimaryLabel,
    load_product_registry,
)

__all__ = [
    "AIProductDefinition",
    "AIProductRegistry",
    "PackageIdentity",
    "PrimaryLabel",
    "load_product_registry",
]
sys.modules[__name__] = _implementation
