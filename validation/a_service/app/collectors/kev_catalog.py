"""Compatibility alias for :mod:`pipeline.sources.legacy.kev_catalog`."""

import sys

from pipeline.sources.legacy import kev_catalog as _implementation
from pipeline.sources.legacy.kev_catalog import (
    HttpResult,
    HttpTransport,
    KevCatalogCollector,
    KevCatalogFetcher,
)

__all__ = ["HttpResult", "HttpTransport", "KevCatalogCollector", "KevCatalogFetcher"]
sys.modules[__name__] = _implementation
