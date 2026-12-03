"""Compatibility alias for :mod:`pipeline.persistence.upsert`."""

import sys

from pipeline.persistence import upsert as _implementation
from pipeline.persistence.upsert import _cve_id, upsert_cve

__all__ = ["_cve_id", "upsert_cve"]
sys.modules[__name__] = _implementation
