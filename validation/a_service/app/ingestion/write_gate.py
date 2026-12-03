"""Compatibility exports for the unchanged transaction-scoped writer gate.

Implementation lives in pipeline.persistence.write_gate; keep historical imports compatible.
"""

from pipeline.persistence.write_gate import (
    IngestionBusyError,
    acquire_write_gate,
)

__all__ = [
    "IngestionBusyError",
    "acquire_write_gate",
]
