"""Compatibility alias for :mod:`pipeline.sources.legacy.nvd_api`."""

import sys

from pipeline.sources.legacy import nvd_api as _implementation
from pipeline.sources.legacy.nvd_api import (
    NvdApiFetcher,
    NvdApiV2Collector,
    NvdHttpResult,
    NvdTransport,
)

__all__ = ["NvdApiFetcher", "NvdApiV2Collector", "NvdHttpResult", "NvdTransport"]
sys.modules[__name__] = _implementation
