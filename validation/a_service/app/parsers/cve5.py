"""Compatibility alias; the implementation lives in pipeline.parsers.cve5."""

import sys

from pipeline.parsers import cve5 as _implementation
from pipeline.parsers.cve5 import (
    _HTTP_URL,
    SUPPORTED_DATA_VERSIONS,
    CVE5ParseError,
    CVE5Parser,
    UnsupportedDataVersionError,
    _adp,
    _boundary,
    _cna,
    _cwes,
    _descriptions,
    _metrics,
    _parse_datetime,
    _products,
    _references,
    parse_cve_bytes,
)

__all__ = [
    "SUPPORTED_DATA_VERSIONS",
    "_HTTP_URL",
    "CVE5ParseError",
    "CVE5Parser",
    "UnsupportedDataVersionError",
    "_adp",
    "_boundary",
    "_cna",
    "_cwes",
    "_descriptions",
    "_metrics",
    "_parse_datetime",
    "_products",
    "_references",
    "parse_cve_bytes",
]

# Keep private attributes and monkeypatches on historical paths on the same module.
sys.modules[__name__] = _implementation
