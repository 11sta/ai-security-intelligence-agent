"""Compatibility exports for the neutral collector contract.

Implementation lives in pipeline.sources.collection; keep historical imports compatible.
"""

from pipeline.sources.collection import (
    BaseCollector,
    CollectedItem,
    CollectionBatch,
    CollectorCheckpoint,
    Operation,
)

__all__ = [
    "BaseCollector",
    "CollectedItem",
    "CollectionBatch",
    "CollectorCheckpoint",
    "Operation",
]
