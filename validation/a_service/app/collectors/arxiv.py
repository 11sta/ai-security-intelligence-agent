"""Compatibility alias for :mod:`pipeline.sources.legacy.arxiv`."""

import sys

from pipeline.sources.legacy import arxiv as _implementation
from pipeline.sources.legacy.arxiv import ArxivCollector, ArxivFetcher, AtomTransport

__all__ = ["ArxivCollector", "ArxivFetcher", "AtomTransport"]
sys.modules[__name__] = _implementation
