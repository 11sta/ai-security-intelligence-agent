"""Existing-C categories with conservative candidate handling."""

from __future__ import annotations

from pipeline.contracts import AICategory, Classification


def classify_products(products: tuple[str, ...], registry: dict[str, AICategory]) -> Classification:
    """Only caller-registered exact product identities confirm deterministic scope.

    No title substring matches, arbitrary model probabilities or human-label claims.
    Conflicting risk layers remain unknown. Registry provenance must be reviewed.
    """
    categories = {registry[product.casefold()] for product in products if product.casefold() in registry}
    categories.discard("unknown")
    categories.discard("none")
    if len(categories) == 1:
        return Classification(
            category=categories.pop(),
            method="deterministic",
            needs_review=False,
            reason="exact identity in reviewed product-to-C-category registry",
        )
    return Classification(reason="no exact identity or conflicting registered risk categories")
