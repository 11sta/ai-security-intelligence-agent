"""Explicit CNA version review, never a strict fact or delivery authority."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Literal

from pydantic import Field

from pipeline.contracts import Evidence, FactModel
from pipeline.enrich.cve import CveFact
from pipeline.enrich.cvss_review import MetricReview, _review_payload
from pipeline.enrich.versions import validate_version_entry

VERSION_REVIEW_PARSER: Literal["pipeline-cna-version-field-review-v1"] = (
    "pipeline-cna-version-field-review-v1"
)


class VersionDeclarationReview(FactModel):
    pointer: str = Field(min_length=1, max_length=512)
    declaration: Any
    state: Literal["VALID_DECLARATION", "REVIEW"]
    reason: Literal["DECLARATION_VALIDATED", "INVALID_VERSION_DECLARATION"]
    diagnostic: str | None = None


class CnaVersionFieldReview(FactModel):
    parser_version: Literal["pipeline-cna-version-field-review-v1"] = VERSION_REVIEW_PARSER
    evidence: Evidence
    available_fields: CveFact
    metrics: tuple[MetricReview, ...]
    version_reviews: tuple[VersionDeclarationReview, ...] = Field(max_length=5000)
    omitted_version_product_indices: tuple[int, ...]
    projection_review: dict[str, Any]
    quality_state: Literal["REVIEW", "STRUCTURED_FIELDS_VALIDATED"]
    handoff_state: Literal["REVIEW", "STRUCTURED_FIELDS_VALIDATED"]
    delivery_allowed: Literal[False] = False
    field_scope: Literal["VALID_SUBSET_NOT_COMPLETE_CVE"] = "VALID_SUBSET_NOT_COMPLETE_CVE"


def review_cna_versions(content: bytes, *, evidence: Evidence) -> CnaVersionFieldReview:
    """Retain all declarations; omit an ambiguous product's ranges from the subset.

    Only the in-memory extraction view changes. No range splitting, source edits,
    inferred repairs, persistence or checked output. Other schema errors raise.
    """
    evidence = Evidence.model_validate(evidence.model_dump())
    if not content or len(content) > 4_000_000:
        raise ValueError("invalid structured response size")
    if hashlib.sha256(content).hexdigest() != evidence.raw_sha256:
        raise ValueError("raw evidence hash mismatch")
    payload = json.loads(content)
    if not isinstance(payload, dict):
        raise TypeError("structured response must be an object")
    # Python's decoder accepts NaN/Infinity; never hide these in omitted fields.
    json.dumps(payload, allow_nan=False)
    cna = payload["containers"]["cna"]
    products = cna.get("affected", [])
    if not isinstance(products, list) or len(products) > 1000:
        raise ValueError("bounded CNA affected list required")
    rows: list[VersionDeclarationReview] = []
    omitted: list[int] = []
    for product_index, product in enumerate(products):
        if not isinstance(product, dict):
            raise TypeError("CNA affected product must be an object")
        entries = product.get("versions", [])
        if not isinstance(entries, list) or len(rows) + len(entries) > 5000:
            raise ValueError("bounded CNA version declaration list required")
        invalid = False
        for index, entry in enumerate(entries):
            diagnostic = None
            try:
                validate_version_entry(entry)
            except (ValueError, TypeError) as exc:
                invalid = True
                diagnostic = str(exc)
            rows.append(
                VersionDeclarationReview(
                    pointer=f"/containers/cna/affected/{product_index}/versions/{index}",
                    declaration=entry,
                    state="REVIEW" if diagnostic else "VALID_DECLARATION",
                    reason="INVALID_VERSION_DECLARATION" if diagnostic else "DECLARATION_VALIDATED",
                    diagnostic=diagnostic,
                )
            )
        if invalid:
            omitted.append(product_index)
            # Keep valid siblings in the review, but do not imply a complete range.
            product.pop("versions", None)
    reviewed = _review_payload(payload, format="cna", evidence=evidence)
    state: Literal["REVIEW", "STRUCTURED_FIELDS_VALIDATED"] = (
        "REVIEW" if omitted or reviewed.handoff_state == "REVIEW" else "STRUCTURED_FIELDS_VALIDATED"
    )
    result = CnaVersionFieldReview(
        evidence=evidence,
        available_fields=reviewed.available_fields,
        metrics=reviewed.metrics,
        version_reviews=tuple(rows),
        omitted_version_product_indices=tuple(omitted),
        projection_review=reviewed.projection_review,
        quality_state=state,
        handoff_state=state,
    )
    if len(result.model_dump_json().encode()) > 32_000_000:
        raise ValueError("version review output exceeds budget")
    return result
