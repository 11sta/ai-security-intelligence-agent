"""Compatibility alias for :mod:`pipeline.sources.legacy.cve_list_v5`."""

import sys

from pipeline.sources.legacy import cve_list_v5 as _implementation
from pipeline.sources.legacy.cve_list_v5 import CVEListV5Collector

__all__ = ["CVEListV5Collector"]
sys.modules[__name__] = _implementation
