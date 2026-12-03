"""Compatibility alias for :mod:`pipeline.sources.legacy.factory`."""

import sys

from pipeline.sources.legacy import factory as _implementation
from pipeline.sources.legacy.factory import SourcePipeline, UnsupportedAdapterError, build_pipeline

__all__ = ["SourcePipeline", "UnsupportedAdapterError", "build_pipeline"]
sys.modules[__name__] = _implementation
