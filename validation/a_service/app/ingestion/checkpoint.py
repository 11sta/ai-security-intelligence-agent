"""Compatibility exports for the two-phase processing cursor.

Implementation lives in pipeline.persistence.checkpoint; keep historical imports compatible.
"""

from pipeline.persistence.checkpoint import (
    commit_processing,
    ensure_checkpoint,
    get_checkpoint,
    record_check_failure,
    record_check_success,
)

__all__ = [
    "commit_processing",
    "ensure_checkpoint",
    "get_checkpoint",
    "record_check_failure",
    "record_check_success",
]
