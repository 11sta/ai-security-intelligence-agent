"""Compatibility alias for :mod:`pipeline.persistence.documents`."""

import sys

from pipeline.persistence import documents as _implementation
from pipeline.persistence.documents import ArxivSourceParser, upsert_document

__all__ = ["ArxivSourceParser", "upsert_document"]
sys.modules[__name__] = _implementation
