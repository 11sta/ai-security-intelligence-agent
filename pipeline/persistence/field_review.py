"""Atomic A-side field review receipts; no new commit, cursor or lock owner."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from datetime import UTC
from typing import Literal

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from pipeline.contracts import Evidence
from pipeline.enrich.cvss_review import CveFieldReview, matches_retained_review, review_cve
from pipeline.enrich.versions import CNA_VERSION_FIELD, extract_version_declarations
from pipeline.neutral.intel import Metric, ParsedIntelItem
from pipeline.parsers.cve5 import parse_cve_bytes
from pipeline.parsers.nvd import parse_nvd_cve_bytes
from pipeline.persistence.models import (
    FieldAssertion,
    OutboxEvent,
    RiskMetric,
    Source,
    SourceRecord,
    Vulnerability,
)
from pipeline.persistence.raw_store import RawEvidenceIntegrityError
from pipeline.persistence.version_review import CnaVersionReviewRequired, version_review_for_record
from pipeline.sources.errors import DataCollectorError

REVIEW_FIELD = "structured_field_review"
CNA_REVIEW_PARSER = "cve5-v5"
NVD_REVIEW_PARSER = "nvd-v2"
_REVIEW_EVENT_TYPES = {
    "cna": ("vulnerability.created", "vulnerability.updated"),
    "nvd": ("nvd.added", "nvd.updated"),
}


def reviewed_item(
    session: Session, content: bytes, record: SourceRecord, *, format: Literal["cna", "nvd"]
) -> tuple[ParsedIntelItem, CveFieldReview | None]:
    # Shape errors remain deterministic quarantine errors, including old callers
    # which have no Session/record attributes when JSON itself is malformed.
    try:
        original = json.loads(content)
    except (ValueError, UnicodeError) as exc:
        raise DataCollectorError("invalid structured JSON; raw retained") from exc
    if not isinstance(original, dict):
        raise DataCollectorError("structured JSON object required")
    if hashlib.sha256(content).hexdigest() != record.content_hash:
        raise RawEvidenceIntegrityError("structured processing raw SHA256 mismatch")
    # Withdrawal processing retains its established separate semantics. It must
    # never be presented as an active reviewed CVE.
    state = original.get("cveMetadata", {}).get("state") if format == "cna" else None
    if format == "cna" and (state == "REJECTED" or original.get("state") == "DELETED"):
        try:
            return parse_cve_bytes(content, source_record_id=record.id), None
        except (ValueError, TypeError, KeyError) as exc:
            raise DataCollectorError("invalid withdrawal; raw retained") from exc
    source = session.get(Source, record.source_id)
    if source is None or record.first_seen_at is None:
        raise ValueError("persisted source and capture time required for field review")
    capture = record.first_seen_at
    evidence = Evidence(
        source_id=source.code,
        raw_sha256=record.content_hash,
        captured_at=capture.replace(tzinfo=UTC) if capture.tzinfo is None else capture,
        parser_version=CNA_REVIEW_PARSER if format == "cna" else NVD_REVIEW_PARSER,
        locator=record.canonical_url or record.raw_object_uri,
    )
    try:
        try:
            review = review_cve(content, format=format, evidence=evidence)
        except (ValueError, TypeError, KeyError):
            if format != "cna":
                raise
            # This explicit signal is handled outside the parser savepoint.
            # Other malformed fields still fail the version review itself.
            version_review = version_review_for_record(session, record, content)
            raise CnaVersionReviewRequired(version_review) from None
        # The neutral parser still extracts its references/identity/products.
        # Its old permissive CVSS conversion never sees malformed scores. The
        # original declaration is preserved in review and original containers.
        if format == "cna":
            original["containers"]["cna"]["metrics"] = []
            item = parse_cve_bytes(json.dumps(original).encode(), source_record_id=record.id)
            item = item.model_copy(
                update={"metadata": {**item.metadata, "containers": json.loads(content)["containers"]}}
            )
        else:
            original["cve"]["metrics"] = {}
            item = parse_nvd_cve_bytes(json.dumps(original).encode(), record.id)
        if review.available_fields.cve_id != record.native_id:
            raise ValueError("reviewed CVE identity differs from source record")
        metrics = tuple(
            Metric(
                metric_type="CVSS", metric_version=m.version, score=m.score, vector=m.vector, source=m.source
            )
            for m in review.available_fields.metrics
        )
        structured_non_cvss = tuple(metric for metric in item.metrics if metric.metric_type != "CVSS")
        return item.model_copy(
            update={"metrics": (*metrics, *structured_non_cvss), "cwes": review.available_fields.cwe_ids}
        ), review
    except (ValueError, TypeError, KeyError) as exc:
        raise DataCollectorError("invalid structured non-CVSS fields; raw retained") from exc


def persist_review(
    session: Session, *, review: CveFieldReview, record: SourceRecord, entity: Vulnerability
) -> None:
    """Same runner savepoint as facts/events; caller alone marks processed.

    Existing global transaction write gate -> entity lock is held by upsert.
    Append historical receipts even for stale source versions, without emitting
    an update or replacing their newer current receipt.
    """
    event_types = _REVIEW_EVENT_TYPES[review.available_fields.authority.lower()]
    events = [
        row
        for row in session.new
        if isinstance(row, OutboxEvent)
        and row.entity_type == "vulnerability"
        and row.entity_id == entity.id
        and row.event_type in event_types
        and str(record.id) in row.evidence_ids
    ]
    if events:
        session.execute(
            update(FieldAssertion)
            .where(
                FieldAssertion.vulnerability_id == entity.id,
                FieldAssertion.source_name == review.evidence.source_id,
                FieldAssertion.field_name == REVIEW_FIELD,
                FieldAssertion.is_current.is_(True),
            )
            .values(is_current=False)
        )
    value = {"source_record_id": str(record.id), "review": review.model_dump(mode="json")}
    if review.projection_review["state"] == "REVIEW":
        value["projection_review"] = review.projection_review
    session.add(
        FieldAssertion(
            vulnerability_id=entity.id,
            field_name=REVIEW_FIELD,
            value_json=value,
            source_record_id=record.id,
            source_name=review.evidence.source_id,
            extraction_method="field_review_v1",
            confidence=0.0,
            evidence_pointer=record.raw_object_uri,
            is_current=bool(events),
        )
    )
    for event in events:
        event.payload = {
            **event.payload,
            "field_review": {
                "field_name": REVIEW_FIELD,
                "source_record_id": str(record.id),
                "raw_sha256": record.content_hash,
                "quality_state": review.handoff_state,
                "valid_metric_count": len(review.available_fields.metrics),
                "review_metric_count": sum(m.state == "REVIEW" for m in review.metrics),
            },
        }
        if "projection_review" in value:
            event.payload = {
                **event.payload,
                "field_review": {
                    **event.payload["field_review"],
                    "projection_review": review.projection_review,
                },
            }


def require_review_receipt(
    session: Session,
    record: SourceRecord,
    raw: bytes,
    *,
    format: Literal["cna", "nvd"],
    require_ready: bool = True,
) -> None:
    """A processed flag is not a quality approval or a replacement for receipt.

    Recompute from original bytes to reject edited/deleted receipt fields. Never
    import this diagnostic wrapper as a standard delivery assertion. Supplemental
    retention may verify a REVIEW receipt without treating it as delivery-ready;
    all original receipt, fact and event checks still apply.
    """
    rows = list(
        session.scalars(
            select(FieldAssertion).where(
                FieldAssertion.source_record_id == record.id,
                FieldAssertion.field_name == REVIEW_FIELD,
            )
        )
    )
    if len(rows) != 1:
        raise ValueError("exactly one persisted field review receipt required")
    row = rows[0]
    saved = CveFieldReview.model_validate(row.value_json["review"])
    expected = review_cve(raw, format=format, evidence=saved.evidence)
    source = session.get(Source, record.source_id)
    capture = record.first_seen_at
    if capture is None:
        raise ValueError("persisted capture time required")
    capture = capture.replace(tzinfo=UTC) if capture.tzinfo is None else capture
    if (
        source is None
        or not matches_retained_review(saved, expected)
        or saved.evidence.raw_sha256 != record.content_hash
        or saved.evidence.source_id != source.code
        or saved.available_fields.cve_id != record.native_id
        or saved.evidence.captured_at != capture
        or saved.evidence.parser_version != record.parser_version
        or saved.evidence.locator != (record.canonical_url or record.raw_object_uri)
        or row.value_json.get("source_record_id") != str(record.id)
        or row.evidence_pointer != record.raw_object_uri
    ):
        raise ValueError("persisted field review receipt differs from raw or record")
    if (
        "projection_review" in row.value_json
        and row.value_json["projection_review"] != saved.projection_review
    ):
        raise ValueError("persisted projection review differs from raw")
    if require_ready and saved.handoff_state == "REVIEW":
        raise ValueError("field review requires REVIEW; processed is not delivery approval")
    actual = Counter(
        (m.metric_version, m.score, m.vector, m.source)
        for m in session.scalars(
            select(RiskMetric).where(
                RiskMetric.source_record_id == record.id,
                RiskMetric.metric_type == "CVSS",
            )
        )
    )
    wanted = Counter((m.version, m.score, m.vector, m.source) for m in saved.available_fields.metrics)
    if actual != wanted:
        raise ValueError("persisted CVSS facts differ from field review receipt")
    cwes = [
        r.value_json.get("cwe")
        for r in session.scalars(
            select(FieldAssertion).where(
                FieldAssertion.source_record_id == record.id,
                FieldAssertion.field_name == "cwe",
            )
        )
    ]
    if Counter(cwes) != Counter(saved.available_fields.cwe_ids):
        raise ValueError("persisted CWE facts differ from field review receipt")
    if format == "cna":
        declarations = extract_version_declarations(json.loads(raw)["containers"]["cna"].get("affected", []))
        retained = [
            r.value_json
            for r in session.scalars(
                select(FieldAssertion)
                .where(
                    FieldAssertion.source_record_id == record.id,
                    FieldAssertion.field_name == CNA_VERSION_FIELD,
                )
                .order_by(FieldAssertion.evidence_pointer)
            )
        ]

        # Pointer lexical order differs from numeric indexes beyond 9.
        def normalize(values: list[dict]) -> Counter[str]:
            return Counter(json.dumps(v, sort_keys=True, ensure_ascii=False) for v in values)

        if normalize(retained) != normalize(declarations):
            raise ValueError("persisted version declarations differ from field review receipt")
        if record.parser_version == "cve5-v5":
            from pipeline.ssvc_retention import require_ssvc_metrics

            require_ssvc_metrics(session, record, raw, entity_id=row.vulnerability_id)
    events = [
        e
        for e in session.scalars(
            select(OutboxEvent).where(
                OutboxEvent.entity_id == row.vulnerability_id,
                OutboxEvent.entity_type == "vulnerability",
                OutboxEvent.event_type.in_(_REVIEW_EVENT_TYPES[format]),
            )
        )
        if str(record.id) in e.evidence_ids
    ]
    expected_event = {
        "field_name": REVIEW_FIELD,
        "source_record_id": str(record.id),
        "raw_sha256": record.content_hash,
        "quality_state": saved.handoff_state
        if "projection_review" in row.value_json
        else saved.quality_state,
        "valid_metric_count": len(saved.available_fields.metrics),
        "review_metric_count": sum(m.state == "REVIEW" for m in saved.metrics),
    }
    if "projection_review" in row.value_json:
        expected_event["projection_review"] = saved.projection_review
    if len(events) != 1 or events[0].payload.get("field_review") != expected_event:
        raise ValueError("persisted field review event missing or inconsistent")
