"""Deterministic AI product identity and relevance assessment."""

from pipeline.relevance.registry import AIProductRegistry, load_product_registry
from pipeline.relevance.rules import RelevanceDecision, assess_relevance
from pipeline.relevance.service import RelevanceService

__all__ = [
    "AIProductRegistry",
    "RelevanceDecision",
    "RelevanceService",
    "assess_relevance",
    "load_product_registry",
]
