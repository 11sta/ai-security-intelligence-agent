"""Compatibility alias for :mod:`pipeline.sources.legacy.net`."""

import sys

from pipeline.sources.legacy import net as _implementation
from pipeline.sources.legacy.net import allowed_hosts_for, open_https, validate_https_url

__all__ = ["allowed_hosts_for", "open_https", "validate_https_url"]
sys.modules[__name__] = _implementation
