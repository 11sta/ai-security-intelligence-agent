"""Compatibility alias; the implementation lives in pipeline.parsers.nvd."""

import sys

from pipeline.parsers import nvd as _implementation
from pipeline.parsers.nvd import (
    _BOUND_TYPES,
    _CVE_ID,
    _CWE,
    _HTTP_URL,
    _METRIC_KEYS,
    NvdPage,
    _as_int,
    _cwes,
    _english_description,
    _load_object,
    _metrics,
    _parse_dt,
    _products,
    _references,
    _version_bound,
    parse_nvd_cve_bytes,
    parse_nvd_page,
    vulnerability_cve_id,
)

__all__ = [
    "_BOUND_TYPES",
    "_CVE_ID",
    "_CWE",
    "_HTTP_URL",
    "_METRIC_KEYS",
    "NvdPage",
    "_as_int",
    "_cwes",
    "_english_description",
    "_load_object",
    "_metrics",
    "_parse_dt",
    "_products",
    "_references",
    "_version_bound",
    "parse_nvd_cve_bytes",
    "parse_nvd_page",
    "vulnerability_cve_id",
]

# Keep private attributes and monkeypatches on historical paths on the same module.
sys.modules[__name__] = _implementation
