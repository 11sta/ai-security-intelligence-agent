"""Compatibility alias for :mod:`pipeline.persistence.kev_upsert`."""

import sys

from pipeline.persistence import kev_upsert as _implementation
from pipeline.persistence.kev_upsert import upsert_kev_entry

__all__ = ["upsert_kev_entry"]
sys.modules[__name__] = _implementation
