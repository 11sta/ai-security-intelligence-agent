"""Compatibility alias for :mod:`pipeline.sources.legacy.git_fetcher`."""

import sys

from pipeline.sources.legacy import git_fetcher as _implementation
from pipeline.sources.legacy.git_fetcher import GitBlobFetcher

__all__ = ["GitBlobFetcher"]
sys.modules[__name__] = _implementation
