"""Checked A-only score evidence, never an existing-C CVE DeliveryJob."""

from __future__ import annotations

import hashlib
import json
from typing import TYPE_CHECKING, Any

from pipeline.enrich.cvss_review import review_cve
from pipeline.storage import EvidenceStore

if TYPE_CHECKING:
    from pipeline.enrich.batch import EnrichmentPlan


def _encode(value: dict[str, Any]) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False).encode()


def _checked_payload(store: EvidenceStore, plan: EnrichmentPlan) -> dict[str, Any]:
    if (
        not plan.check_cvss_contexts
        or not plan.review_cvss_fields
        or plan.review_cna_version_fields
        or plan.preflight_all_fields
        or not plan.structured
        or plan.documents
        or plan.kev
        or plan.epss
        or plan.track_kev_checks
    ):
        raise ValueError("checked CVSS context evidence requires explicit structured-only review mode")
    records: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    raw_bytes = 0
    for ref in plan.structured:
        identity = (
            ref.format,
            ref.evidence.source_id,
            ref.evidence.raw_sha256,
            ref.evidence.parser_version,
        )
        if ref.evidence.source_id != plan.source.id or identity in seen:
            raise ValueError("source binding mismatch or duplicate score evidence input")
        seen.add(identity)
        content = store.read_raw(ref.raw_relative, ref.evidence.raw_sha256)
        raw_bytes += len(content)
        if raw_bytes > 16_000_000:
            raise ValueError("checked CVSS context input budget exceeded")
        review = review_cve(content, format=ref.format, evidence=ref.evidence)
        context = review.score_context_review
        if review.quality_state != "STRUCTURED_FIELDS_VALIDATED" or context["classification"] not in {
            "SINGLE_VALUE",
            "DISTINCT_DECLARED_CONTEXTS",
        }:
            raise ValueError("CVSS evidence requires valid declarations and resolvable declared contexts")
        records.append(context)
    plan_bytes = _encode(plan.model_dump(mode="json"))
    payload = {
        "schema": "a-cvss-context-evidence-v1",
        "scope": "CVSS_DECLARATIONS_ONLY_NOT_SINGLE_VALUE_CVE_DELIVERY",
        "a_evidence_state": "CHECKED",
        "plan_content_sha256": hashlib.sha256(plan_bytes).hexdigest(),
        "source": plan.source.model_dump(mode="json"),
        "references": [r.model_dump(mode="json") for r in plan.structured],
        "records": records,
        "c_delivery_allowed": False,
        "database_written": False,
        "provenance_verified": False,
        "human_quality": None,
    }
    # Match EvidenceStore.read_review's existing budget; split inputs, never truncate.
    if len(_encode(payload)) > 2_000_000:
        raise ValueError("checked CVSS context output exceeds read budget; split batch")
    return payload


def prepare_checked_contexts(store: EvidenceStore, plan: EnrichmentPlan) -> dict[str, str]:
    """Recompute first, then exclusively write or verify an identical prior artifact."""
    payload = _checked_payload(store, plan)
    content = _encode(payload)
    digest = hashlib.sha256(content).hexdigest()
    relative = f"cvss-context/{digest}.json"
    try:
        store.write_new(relative, content)
    except FileExistsError:
        if store.read_review(relative, digest) != content:
            raise ValueError("existing checked CVSS context evidence differs") from None
    return {"relative": relative, "sha256": digest, "scope": payload["scope"]}


def read_checked_contexts(
    store: EvidenceStore, *, relative: str, sha256: str, expected_plan: EnrichmentPlan
) -> dict[str, Any]:
    """Caller binds the expected plan; a recomputed hash alone cannot bless edits."""
    content = store.read_review(relative, sha256)
    expected = _checked_payload(store, expected_plan)
    if content != _encode(expected):
        raise ValueError("checked CVSS context evidence differs from plan or raw")
    return expected
