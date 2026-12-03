"""Compatibility alias for :mod:`pipeline.relevance.service`."""

import sys

from pipeline.relevance import service as _implementation
from pipeline.relevance.service import RelevanceService

__all__ = ["RelevanceService"]
sys.modules[__name__] = _implementation
