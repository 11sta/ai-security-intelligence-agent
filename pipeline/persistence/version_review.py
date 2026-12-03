"""A-only source-record review snapshots; never partial vulnerability upserts."""

from __future__ import annotations

import uuid
from datetime import UTC

from sqlalchemy.orm import Session

from pipeline.contracts import Evidence
from pipeline.enrich.version_review import VERSION_REVIEW_PARSER, CnaVersionFieldReview, review_cna_versions
from pipeline.persistence.models import OutboxEvent, Source, SourceRecord

VERSION_REVIEW_EVENT = "source_record.version_review_required"


class CnaVersionReviewRequired(Exception):
    """Deterministic partial extraction, not successful processing/quarantine."""

    def __init__(self, review: CnaVersionFieldReview) -> None:
        super().__init__("CNA version declarations require machine review; raw retained")
        self.review = review


def version_review_for_record(session: Session, record: SourceRecord, raw: bytes) -> CnaVersionFieldReview:
    source = session.get(Source, record.source_id)
    if source is None or record.first_seen_at is None:
        raise ValueError("persisted source and discovery time required")
    captured = record.first_seen_at
    review = review_cna_versions(
        raw,
        evidence=Evidence(
            source_id=source.code,
            raw_sha256=record.content_hash,
            captured_at=captured.replace(tzinfo=UTC) if captured.tzinfo is None else captured.astimezone(UTC),
            parser_version=VERSION_REVIEW_PARSER,
            locator=record.canonical_url or record.raw_object_uri,
        ),
    )
    if review.available_fields.cve_id != record.native_id or not review.omitted_version_product_indices:
        raise ValueError("anomalous CNA version identity required")
    return review


def _event_id(record: SourceRecord) -> uuid.UUID:
    return uuid.uuid5(uuid.NAMESPACE_URL, f"{VERSION_REVIEW_PARSER}:{record.id}:{record.content_hash}")


def retain_version_review(
    session: Session,
    *,
    record: SourceRecord,
    raw: bytes,
    review: CnaVersionFieldReview,
    allow_legacy_quarantine: bool = False,
) -> None:
    """Caller owns writer gate, savepoint and commit; no new lock ordering.

    Recompute the exception payload before persisting. Stable event identity
    provides replay idempotency, independently of vulnerability entity versions.
    """
    legacy = allow_legacy_quarantine and record.processed and record.status == "quarantined"
    if not legacy and (record.processed or record.status not in {"stored", "review_required"}):
        raise ValueError("only unprocessed source records may retain version reviews")
    expected = version_review_for_record(session, record, raw)
    if expected.model_dump(mode="json") != review.model_dump(mode="json"):
        raise ValueError("version review snapshot differs from original evidence")
    payload = {
        "source_record_id": str(record.id),
        "raw_sha256": record.content_hash,
        "review": expected.model_dump(mode="json"),
        "processing_complete": False,
        "delivery_allowed": False,
    }
    event = session.get(OutboxEvent, _event_id(record))
    if event is not None:
        if (
            event.event_type != VERSION_REVIEW_EVENT
            or event.entity_type != "source_record"
            or event.entity_id != record.id
            or event.entity_version != 1
            or event.evidence_ids != [str(record.id)]
            or event.changed_fields != ["version_review"]
            or event.payload != payload
        ):
            raise ValueError("persisted version review event differs from evidence")
        return
    session.add(
        OutboxEvent(
            id=_event_id(record),
            event_type=VERSION_REVIEW_EVENT,
            entity_type="source_record",
            entity_id=record.id,
            entity_version=1,
            changed_fields=["version_review"],
            evidence_ids=[str(record.id)],
            payload=payload,
        )
    )
