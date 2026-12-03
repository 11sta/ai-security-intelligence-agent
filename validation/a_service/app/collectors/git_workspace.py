"""Compatibility alias for :mod:`pipeline.sources.legacy.git_workspace`."""

import sys

from pipeline.sources.legacy import git_workspace as _implementation
from pipeline.sources.legacy.git_workspace import (
    CheckpointUnreachableError,
    GitChange,
    GitWorkspace,
)

__all__ = ["CheckpointUnreachableError", "GitChange", "GitWorkspace"]
sys.modules[__name__] = _implementation
