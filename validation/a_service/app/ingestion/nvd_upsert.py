"""Compatibility alias for :mod:`pipeline.persistence.nvd_upsert`."""

import sys

from pipeline.persistence import nvd_upsert as _implementation
from pipeline.persistence.nvd_upsert import upsert_nvd_item

__all__ = ["upsert_nvd_item"]
sys.modules[__name__] = _implementation
