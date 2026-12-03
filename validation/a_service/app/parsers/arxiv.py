"""Compatibility alias; the implementation lives in pipeline.parsers.arxiv."""

import sys

from pipeline.parsers import arxiv as _implementation
from pipeline.parsers.arxiv import (
    _ARXIV_ID,
    ATOM,
    MAX_FEED_BYTES,
    OPEN_SEARCH,
    ArxivFeedError,
    _relevance,
    _text,
    _timestamp,
    parse_arxiv_feed,
)

__all__ = [
    "ATOM",
    "MAX_FEED_BYTES",
    "OPEN_SEARCH",
    "_ARXIV_ID",
    "ArxivFeedError",
    "_relevance",
    "_text",
    "_timestamp",
    "parse_arxiv_feed",
]

# Keep private attributes and monkeypatches on historical paths on the same module.
sys.modules[__name__] = _implementation
