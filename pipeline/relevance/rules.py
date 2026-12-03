"""Conservative deterministic AI relevance rules.

Structured product identities can confirm inclusion. Text keywords and aliases only
create review candidates; lack of a match never means exclusion.
"""

from __future__ import annotations

import re
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field

from pipeline.neutral.intel import ParsedIntelItem
from pipeline.relevance.registry import AIProductDefinition, AIProductRegistry

ScopeStatus = Literal["include", "review", "exclude"]
DecisionLabel = Literal["AI-core", "AI-Apply", "AI-supply", "non-AI", "unknown"]

_MECHANISMS: dict[str, re.Pattern[str]] = {
    "prompt_injection": re.compile(r"\b(?:indirect\s+)?prompt\s+injection\b", re.IGNORECASE),
    "model_extraction": re.compile(r"\bmodel\s+(?:extraction|stealing)\b", re.IGNORECASE),
    "model_poisoning": re.compile(r"\b(?:model|data)\s+poisoning\b", re.IGNORECASE),
    "adversarial_example": re.compile(r"\badversarial\s+(?:example|attack)\b", re.IGNORECASE),
    "xss": re.compile(r"\b(?:cross[- ]site scripting|xss)\b", re.IGNORECASE),
    "path_traversal": re.compile(r"\bpath traversal\b", re.IGNORECASE),
}


class CandidateReason(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    product_id: str
    signal_type: Literal["purl", "package", "cpe", "product", "repository", "domain", "alias"]
    matched_value: str
    strength: Literal["confirmed", "candidate"]


class RelevanceDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    scope_status: ScopeStatus
    primary_label: DecisionLabel
    candidate_label: DecisionLabel
    candidate_reasons: tuple[CandidateReason, ...] = ()
    matched_product_ids: tuple[str, ...] = ()
    mechanism_tags: tuple[str, ...] = ()
    defect_component: str | None = None
    affected_ai_products: tuple[str, ...] = ()
    relevance_confidence: float = Field(ge=0, le=1)
    classification_confidence: float = Field(ge=0, le=1)
    rule_version: str
    review_status: Literal["auto_confirmed", "needs_review", "human_confirmed"]
    decision_method: Literal["deterministic", "model_candidate", "human"] = "deterministic"


def assess_relevance(
    item: ParsedIntelItem,
    registry: AIProductRegistry,
) -> RelevanceDecision:
    reasons: list[CandidateReason] = []
    products_by_id = {product.id: product for product in registry.products}

    for product in registry.products:
        reasons.extend(_structured_reasons(item, product))
        reasons.extend(_reference_reasons(item, product))
        reasons.extend(_text_reasons(item, product))

    reasons = _dedupe_reasons(reasons)
    confirmed_ids = sorted({reason.product_id for reason in reasons if reason.strength == "confirmed"})
    candidate_ids = sorted({reason.product_id for reason in reasons})
    mechanism_tags = _mechanism_tags(item)

    if confirmed_ids:
        labels = {products_by_id[product_id].primary_label for product_id in confirmed_ids}
        primary_label: DecisionLabel = labels.pop() if len(labels) == 1 else "unknown"
        return RelevanceDecision(
            scope_status="include",
            primary_label=primary_label,
            candidate_label=primary_label,
            candidate_reasons=tuple(reasons),
            matched_product_ids=tuple(confirmed_ids),
            mechanism_tags=mechanism_tags,
            defect_component=_defect_component(item, confirmed_ids, products_by_id),
            affected_ai_products=tuple(confirmed_ids),
            relevance_confidence=0.99,
            classification_confidence=0.95 if primary_label != "unknown" else 0.55,
            rule_version=registry.rule_version,
            review_status="auto_confirmed",
        )

    if candidate_ids:
        labels = {products_by_id[product_id].primary_label for product_id in candidate_ids}
        candidate_label: DecisionLabel = labels.pop() if len(labels) == 1 else "unknown"
        return RelevanceDecision(
            scope_status="review",
            primary_label="unknown",
            candidate_label=candidate_label,
            candidate_reasons=tuple(reasons),
            matched_product_ids=tuple(candidate_ids),
            mechanism_tags=mechanism_tags,
            affected_ai_products=tuple(candidate_ids),
            relevance_confidence=0.55,
            classification_confidence=0.0,
            rule_version=registry.rule_version,
            review_status="needs_review",
        )

    return RelevanceDecision(
        scope_status="review",
        primary_label="unknown",
        candidate_label="unknown",
        mechanism_tags=mechanism_tags,
        relevance_confidence=0.0,
        classification_confidence=0.0,
        rule_version=registry.rule_version,
        review_status="needs_review",
    )


def _structured_reasons(
    item: ParsedIntelItem,
    product: AIProductDefinition,
) -> list[CandidateReason]:
    reasons: list[CandidateReason] = []
    package_keys = {
        (package.ecosystem.casefold(), package.name.casefold()): package for package in product.packages
    }
    purls = {package.purl.casefold() for package in product.packages}
    cpe_prefixes = tuple(prefix.casefold() for prefix in product.cpe_prefixes)

    for affected in item.products:
        if affected.purl and affected.purl.casefold() in purls:
            reasons.append(_reason(product.id, "purl", affected.purl, "confirmed"))
        if affected.ecosystem and affected.package_name:
            key = (affected.ecosystem.casefold(), affected.package_name.casefold())
            if key in package_keys:
                reasons.append(
                    _reason(
                        product.id,
                        "package",
                        f"{affected.ecosystem}:{affected.package_name}",
                        "confirmed",
                    )
                )
        if affected.cpe and any(affected.cpe.casefold().startswith(p) for p in cpe_prefixes):
            reasons.append(_reason(product.id, "cpe", affected.cpe, "confirmed"))
        if affected.product and affected.product.casefold() in product.normalized_aliases:
            reasons.append(_reason(product.id, "product", affected.product, "confirmed"))
    return reasons


def _reference_reasons(
    item: ParsedIntelItem,
    product: AIProductDefinition,
) -> list[CandidateReason]:
    reasons: list[CandidateReason] = []
    domains = {domain.casefold() for domain in product.advisory_domains}
    for reference in item.references:
        parts = urlsplit(str(reference.url))
        host = (parts.hostname or "").casefold()
        path = parts.path.rstrip("/").casefold()
        if any(
            host == repo_host and (path == repo_path or path.startswith(repo_path + "/"))
            for repo_host, repo_path in product.repository_keys
        ):
            reasons.append(_reason(product.id, "repository", str(reference.url), "confirmed"))
        elif host in domains:
            reasons.append(_reason(product.id, "domain", host, "candidate"))
    return reasons


def _text_reasons(
    item: ParsedIntelItem,
    product: AIProductDefinition,
) -> list[CandidateReason]:
    text = " ".join(part for part in (item.title, item.summary) if part)
    if not text:
        return []
    reasons: list[CandidateReason] = []
    for alias in sorted(product.normalized_aliases, key=len, reverse=True):
        if _contains_alias(text, alias):
            reasons.append(_reason(product.id, "alias", alias, "candidate"))
    return reasons


def _contains_alias(text: str, alias: str) -> bool:
    return re.search(rf"(?<![\w-]){re.escape(alias)}(?![\w-])", text, re.IGNORECASE) is not None


def _mechanism_tags(item: ParsedIntelItem) -> tuple[str, ...]:
    text = " ".join(part for part in (item.title, item.summary) if part)
    return tuple(tag for tag, pattern in _MECHANISMS.items() if pattern.search(text))


def _defect_component(
    item: ParsedIntelItem,
    confirmed_ids: list[str],
    products_by_id: dict[str, AIProductDefinition],
) -> str | None:
    for affected in item.products:
        if affected.package_name:
            return affected.package_name
        if affected.product:
            return affected.product
    if len(confirmed_ids) == 1:
        return products_by_id[confirmed_ids[0]].name
    return None


def _reason(
    product_id: str,
    signal_type: Literal["purl", "package", "cpe", "product", "repository", "domain", "alias"],
    matched_value: str,
    strength: Literal["confirmed", "candidate"],
) -> CandidateReason:
    return CandidateReason(
        product_id=product_id,
        signal_type=signal_type,
        matched_value=matched_value,
        strength=strength,
    )


def _dedupe_reasons(reasons: list[CandidateReason]) -> list[CandidateReason]:
    unique: dict[tuple[str, str, str, str], CandidateReason] = {}
    for reason in reasons:
        key = (
            reason.product_id,
            reason.signal_type,
            reason.matched_value.casefold(),
            reason.strength,
        )
        unique.setdefault(key, reason)
    return list(unique.values())


__all__ = ["CandidateReason", "RelevanceDecision", "assess_relevance"]
