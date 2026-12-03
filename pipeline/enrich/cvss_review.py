"""Explicit, non-deliverable CVSS field review over hash-bound retained bytes.

Strict parsers remain the delivery authority. A bad metric must not hide other
structured fields, nor may a surviving metric silently authorize delivery.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Literal

from pydantic import Field, SerializerFunctionWrapHandler, model_serializer

from pipeline.contracts import Evidence, FactModel
from pipeline.enrich.cve import CveFact, CvssFact, parse_cna, parse_nvd
from pipeline.enrich.cvss2 import base_score as score2
from pipeline.enrich.cvss3 import base_score as score3
from pipeline.enrich.cvss4 import base_score as score4
from pipeline.enrich.cvss4 import score_scope, vector_score

REVIEW_PARSER: Literal["pipeline-cvss-field-review-v1"] = "pipeline-cvss-field-review-v1"
_CNA = {"cvssV4_0": "4.0", "cvssV3_1": "3.1", "cvssV3_0": "3.0", "cvssV2_0": "2.0"}
_NVD = {"cvssMetricV40": "4.0", "cvssMetricV31": "3.1", "cvssMetricV30": "3.0", "cvssMetricV2": "2.0"}


class MetricReview(FactModel):
    pointer: str = Field(min_length=1, max_length=512)
    # Includes the original provider/type/scenario container, not only score.
    declaration: dict[str, Any]
    metric_key: str
    state: Literal["VALID_BASE", "VALID_VECTOR", "REVIEW"]
    reason: Literal[
        "BASE_VALIDATED", "VECTOR_VALIDATED", "INVALID_CVSS_DECLARATION", "BASE_SCORE_VECTOR_MISMATCH"
    ]
    calculated_base: float | None = None
    calculated_vector: float | None = None
    score_scope: str | None = None

    @model_serializer(mode="wrap")
    def compatible_fields(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        result: dict[str, Any] = handler(self)
        for key in ("calculated_vector", "score_scope"):
            if result.get(key) is None:
                result.pop(key, None)
        return result


class CveFieldReview(FactModel):
    parser_version: Literal["pipeline-cvss-field-review-v1"] = REVIEW_PARSER
    evidence: Evidence
    available_fields: CveFact
    metrics: tuple[MetricReview, ...] = Field(max_length=1000)
    quality_state: Literal["REVIEW", "STRUCTURED_FIELDS_VALIDATED"]
    # This wrapper is deliberately not a FactAssertion, ResolvedCve or Job.
    delivery_allowed: Literal[False] = False

    @property
    def score_context_review(self) -> dict[str, Any]:
        """Derived evidence view; immutable receipt bytes and scalar gate unchanged."""
        from pipeline.enrich.cvss_context import review_score_contexts

        return review_score_contexts(self)

    @property
    def projection_review(self) -> dict[str, Any]:
        """Derived current gate, outside the immutable v1 metric receipt bytes."""
        rank = {"2.0": 0, "3.0": 1, "3.1": 2, "4.0": 3}
        metrics = self.available_fields.metrics
        latest = max((rank[m.version] for m in metrics), default=-1)
        candidates = [m for m in metrics if rank[m.version] == latest]
        ambiguous = len({(m.score, m.vector) for m in candidates}) > 1
        version = candidates[0].version if candidates else None
        return {
            "policy": "cvss-single-value-readiness-v1",
            "state": "REVIEW" if ambiguous else "READY",
            "reason": "MULTIPLE_LATEST_VERSION_VALUES" if ambiguous else "NO_SELECTION_CONFLICT",
            "version": version,
            "declarations": [
                {"pointer": row.pointer, "declaration": row.declaration}
                for row in self.metrics
                if ambiguous
                and row.state != "REVIEW"
                and row.declaration.get(row.metric_key, {}).get("version") == version
            ],
        }

    @property
    def handoff_state(self) -> Literal["REVIEW", "STRUCTURED_FIELDS_VALIDATED"]:
        return (
            "REVIEW"
            if self.quality_state == "REVIEW" or self.projection_review["state"] == "REVIEW"
            else "STRUCTURED_FIELDS_VALIDATED"
        )


def matches_retained_review(saved: CveFieldReview, current: CveFieldReview) -> bool:
    """Accept omitted derived context on an otherwise identical Base receipt.

    Recomputed source declarations/evidence/fields remain authoritative. This
    cannot promote an old REVIEW or repair a changed score, vector or pointer.
    Neither receipt is rewritten; the scalar handoff decision remains separate.
    """
    if saved == current:
        return True
    if len(saved.metrics) != len(current.metrics):
        return False
    normalized: list[MetricReview] = []
    for old, new in zip(saved.metrics, current.metrics, strict=True):
        if old == new:
            normalized.append(new)
            continue
        if (
            old.state == "VALID_VECTOR"
            and old.reason == "VECTOR_VALIDATED"
            and old.calculated_vector == old.calculated_base
            and new.state == "VALID_BASE"
            and new.reason == "BASE_VALIDATED"
            and old == new.model_copy(update={"state": "VALID_VECTOR", "reason": "VECTOR_VALIDATED"})
        ):
            normalized.append(old)
            continue
        if not (
            old.state == "VALID_BASE"
            and old.reason == "BASE_VALIDATED"
            and old.calculated_vector is None
            and old.score_scope is None
            and new.state == "VALID_BASE"
            and new.reason == "BASE_VALIDATED"
            and new.calculated_base is not None
            and new.declaration.get(new.metric_key, {}).get("version") == "4.0"
            and new.declaration[new.metric_key].get("baseScore") == new.calculated_base
        ):
            return False
        compatible = new.model_copy(
            update={
                "state": "VALID_BASE",
                "reason": "BASE_VALIDATED",
                "calculated_vector": None,
                "score_scope": None,
            }
        )
        if old != compatible:
            return False
        normalized.append(compatible)
    return saved == current.model_copy(update={"metrics": tuple(normalized)})


def _metric(
    declaration: dict[str, Any], *, key: str, version: str, source: object, pointer: str
) -> MetricReview:
    data = declaration.get(key)
    calculated = None
    calculated_vector = None
    scope = None
    reason: Literal["INVALID_CVSS_DECLARATION", "BASE_SCORE_VECTOR_MISMATCH"] = "INVALID_CVSS_DECLARATION"
    try:
        if not isinstance(data, dict) or data.get("version") != version:
            raise ValueError("metric bucket/version disagree")
        vector = data["vectorString"]
        if not isinstance(vector, str) or not 1 <= len(vector) <= 255:
            raise ValueError("bounded CVSS vector text required")
        # baseScore is CVSS-B; retain the full-vector calculation separately.
        if version == "4.0":
            calculated = score4(vector)
            if score_scope(vector) != "CVSS-B":
                scope = score_scope(vector)
                calculated_vector = vector_score(vector)
        elif version == "2.0":
            calculated = score2(vector, version=version)
        else:
            calculated = score3(vector, version=version)
        if not isinstance(source, str) or not 1 <= len(source) <= 100:
            raise ValueError("explicit metric provider required")
        CvssFact.model_validate(
            {"score": data["baseScore"], "vector": vector, "version": version, "source": source}
        )
    except (ValueError, TypeError, KeyError):
        if isinstance(data, dict):
            declared = data.get("baseScore")
            if (
                calculated is not None
                and isinstance(declared, (int, float))
                and not isinstance(declared, bool)
                and 0 <= declared <= 10
                and round(declared, 1) == declared
                and declared != calculated
                and data.get("version") == version
                and isinstance(source, str)
                and source
            ):
                reason = "BASE_SCORE_VECTOR_MISMATCH"
        return MetricReview(
            pointer=pointer,
            declaration=declaration,
            metric_key=key,
            state="REVIEW",
            reason=reason,
            calculated_base=calculated,
            calculated_vector=calculated_vector,
            score_scope=scope,
        )
    return MetricReview(
        pointer=pointer,
        declaration=declaration,
        metric_key=key,
        state="VALID_BASE",
        reason="BASE_VALIDATED",
        calculated_base=calculated,
        calculated_vector=calculated_vector,
        score_scope=scope,
    )


def review_cve(content: bytes, *, format: Literal["cna", "nvd"], evidence: Evidence) -> CveFieldReview:
    """Reparse other fields strictly; isolate CVSS errors only, without writes.

    Original bytes are neither patched nor relabelled. The copied metric view
    is solely an intermediate for strict non-CVSS extraction, never evidence.
    Non-CVSS/schema errors still raise; they are not downgraded to REVIEW.
    """
    evidence = Evidence.model_validate(evidence.model_dump())
    if not content or len(content) > 4_000_000:
        raise ValueError("invalid structured response size")
    if hashlib.sha256(content).hexdigest() != evidence.raw_sha256:
        raise ValueError("raw evidence hash mismatch")
    payload = json.loads(content)
    if not isinstance(payload, dict):
        raise TypeError("structured response must be an object")
    return _review_payload(payload, format=format, evidence=evidence)


def _review_payload(
    payload: dict[str, Any], *, format: Literal["cna", "nvd"], evidence: Evidence
) -> CveFieldReview:
    """Review-only extraction; caller binds original bytes before selecting fields."""
    rows: list[MetricReview] = []
    if format == "cna":
        cna = payload["containers"]["cna"]
        entries = cna.get("metrics", [])
        if not isinstance(entries, list) or len(entries) > 1000:
            raise ValueError("bounded CNA metric list required")
        filtered = []
        for index, entry in enumerate(entries):
            if not isinstance(entry, dict):
                raise TypeError("CNA metric entry must be an object")
            kept = dict(entry)
            for key, version in _CNA.items():
                if key not in entry:
                    continue
                row = _metric(
                    entry,
                    key=key,
                    version=version,
                    source=cna.get("providerMetadata", {}).get("orgId") or "CNA",
                    pointer=f"/containers/cna/metrics/{index}/{key}",
                )
                rows.append(row)
                if len(rows) > 1000:
                    raise ValueError("CVSS declaration count exceeds review budget")
                if row.state == "REVIEW":
                    del kept[key]
            filtered.append(kept)
        cna["metrics"] = filtered
        fact = parse_cna(json.dumps(payload, allow_nan=False).encode())
    elif format == "nvd":
        metrics = payload["cve"].get("metrics", {})
        if not isinstance(metrics, dict):
            raise TypeError("NVD metrics must be an object")
        for key, version in _NVD.items():
            entries = metrics.get(key, [])
            if not isinstance(entries, list) or len(entries) > 1000:
                raise ValueError("bounded NVD metric list required")
            kept_entries = []
            for index, entry in enumerate(entries):
                if not isinstance(entry, dict):
                    raise TypeError("NVD metric entry must be an object")
                row = _metric(
                    entry,
                    key="cvssData",
                    version=version,
                    source=entry.get("source"),
                    pointer=f"/cve/metrics/{key}/{index}" + ("/cvssData" if "cvssData" in entry else ""),
                )
                rows.append(row)
                if len(rows) > 1000:
                    raise ValueError("CVSS declaration count exceeds review budget")
                if row.state != "REVIEW":
                    kept_entries.append(entry)
            if key in metrics:
                metrics[key] = kept_entries
        fact = parse_nvd(json.dumps(payload, allow_nan=False).encode())
    else:
        raise ValueError("unsupported structured review format")
    return CveFieldReview(
        evidence=evidence,
        available_fields=fact,
        metrics=tuple(rows),
        quality_state="REVIEW" if any(r.state == "REVIEW" for r in rows) else "STRUCTURED_FIELDS_VALIDATED",
    )
