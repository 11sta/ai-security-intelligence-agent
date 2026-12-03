"""Compatibility alias for :mod:`pipeline.persistence.nvd_parser_adapter`."""

import sys

from pipeline.persistence import nvd_parser_adapter as _implementation
from pipeline.persistence.nvd_parser_adapter import NvdSourceParser

__all__ = ["NvdSourceParser"]
sys.modules[__name__] = _implementation
