"""Compatibility exports for collector error identities.

Implementation lives in pipeline.sources.errors; keep historical imports compatible.
"""

from pipeline.sources.errors import (
    CollectorError,
    ConfigCollectorError,
    DataCollectorError,
    TransientCollectorError,
)

__all__ = [
    "CollectorError",
    "ConfigCollectorError",
    "DataCollectorError",
    "TransientCollectorError",
]
