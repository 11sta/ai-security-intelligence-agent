"""Compatibility alias for :mod:`pipeline.persistence.kev_parser_adapter`."""

import sys

from pipeline.persistence import kev_parser_adapter as _implementation
from pipeline.persistence.kev_parser_adapter import KevSourceParser

__all__ = ["KevSourceParser"]
sys.modules[__name__] = _implementation
