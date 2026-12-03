"""Compatibility exports for the single A ingestion state machine.

Implementation lives in pipeline.persistence.runner; keep historical imports compatible.
"""

from pipeline.persistence.runner import (
    IngestionRunner,
    IngestionRunResult,
    RawContentFetcher,
    SourceParser,
)

__all__ = [
    "IngestionRunResult",
    "IngestionRunner",
    "RawContentFetcher",
    "SourceParser",
]
