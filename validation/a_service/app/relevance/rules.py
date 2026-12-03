"""Compatibility alias for :mod:`pipeline.relevance.rules`."""

import sys

from pipeline.relevance import rules as _implementation
from pipeline.relevance.rules import CandidateReason, RelevanceDecision, assess_relevance

__all__ = ["CandidateReason", "RelevanceDecision", "assess_relevance"]
sys.modules[__name__] = _implementation
