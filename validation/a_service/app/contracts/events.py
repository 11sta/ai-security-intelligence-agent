"""Compatibility alias; the implementation lives in pipeline.neutral.events."""

import sys

from pipeline.neutral import events as _implementation
from pipeline.neutral.events import (
    EventType,
    OutboxEventPayload,
)

__all__ = ["EventType", "OutboxEventPayload"]

# Keep private attributes and monkeypatches on historical paths on the same module.
sys.modules[__name__] = _implementation
