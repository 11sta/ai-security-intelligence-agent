"""Compatibility alias; the implementation lives in pipeline.parsers.kev."""

import sys

from pipeline.parsers import kev as _implementation
from pipeline.parsers.kev import (
    KevCatalog,
    KevCatalogMeta,
    KevEntry,
    KevParseError,
    _parse_date,
    _parse_datetime,
    _parse_entry,
    parse_kev_bytes,
)

__all__ = [
    "KevCatalog",
    "KevCatalogMeta",
    "KevEntry",
    "KevParseError",
    "_parse_date",
    "_parse_datetime",
    "_parse_entry",
    "parse_kev_bytes",
]

# Keep private attributes and monkeypatches on historical paths on the same module.
sys.modules[__name__] = _implementation
