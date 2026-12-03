"""Compatibility alias for :mod:`pipeline.persistence.cve5_parser_adapter`."""

import sys

from pipeline.persistence import cve5_parser_adapter as _implementation
from pipeline.persistence.cve5_parser_adapter import CVE5SourceParser

__all__ = ["CVE5SourceParser"]
sys.modules[__name__] = _implementation
