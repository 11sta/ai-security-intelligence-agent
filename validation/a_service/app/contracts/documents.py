"""Compatibility alias; the implementation lives in pipeline.neutral.documents."""

import sys

from pipeline.neutral import documents as _implementation
from pipeline.neutral.documents import (
    DocumentType,
    ParsedDocument,
)

__all__ = ["DocumentType", "ParsedDocument"]

# Keep private attributes and monkeypatches on historical paths on the same module.
sys.modules[__name__] = _implementation
