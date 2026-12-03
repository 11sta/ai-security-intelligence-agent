"""Immutable document versions and outbox under the existing transaction writer gate."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from uuid import NAMESPACE_URL, uuid5

from sqlalchemy import select
from sqlalchemy.orm import Session

from pipeline.neutral.documents import ObservedDocument, ParsedDocument
from pipeline.parsers.arxiv import parse_arxiv_feed
from pipeline.persistence.models import Document, OutboxEvent, SourceRecord
from pipeline.persistence.write_gate import acquire_write_gate


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def upsert_document(
    session: Session, item: ParsedDocument | ObservedDocument, record: SourceRecord
) -> Document:
    """Do not commit here: document/event/processed/cursor are the runner's transaction.

    Acquisition order stays global try-gate first; no additional row-lock dependency.
    Repeated acquisition in an already-gated PG transaction is reentrant. A contender
    is immediately busy, not queued/retried. No network calls inside this function.
    """
    acquire_write_gate(session)
    logical_id = uuid5(NAMESPACE_URL, f"a-document:{record.source_id}:{item.native_id}")
    normalized = json.dumps(
        item.model_dump(mode="json"), sort_keys=True, ensure_ascii=False, separators=(",", ":")
    )
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    current = session.scalar(
        select(Document).where(Document.logical_id == logical_id).order_by(Document.version.desc()).limit(1)
    )
    if current is not None:
        old_article = (current.document_metadata or {}).get("article_version")
        new_article = item.metadata.get("article_version")
        if isinstance(old_article, int) and isinstance(new_article, int) and new_article < old_article:
            return current
        if current.content_hash == digest:
            return current
        if current.updated_at is not None:
            if item.modified_at is None:
                raise ValueError("unknown modification cannot replace known source version")
            if _utc(item.modified_at) < _utc(current.updated_at):
                return current
        # A previously processed content version never creates another version/event.
        duplicate = session.scalar(
            select(Document).where(Document.logical_id == logical_id, Document.content_hash == digest)
        )
        if duplicate is not None:
            return current
    metadata = dict(item.metadata)
    metadata["body_sha256"] = hashlib.sha256(item.body_text.encode("utf-8")).hexdigest()
    metadata["content_hash_kind"] = "normalized_document"
    document = Document(
        logical_id=logical_id,
        version=(current.version or 0) + 1 if current is not None else 1,
        source_id=record.source_id,
        native_id=item.native_id,
        document_type=item.document_type,
        title=item.title,
        language=item.language,
        published_at=item.published_at,
        updated_at=item.modified_at,
        canonical_url=str(item.canonical_url),
        raw_object_uri=record.raw_object_uri,
        content_hash=digest,
        source_record_id=record.id,
        summary=item.summary,
        body_text=item.body_text,
        body_kind=item.body_kind,
        document_metadata=metadata,
    )
    session.add(document)
    session.flush()
    session.add(
        OutboxEvent(
            event_type="document.created" if current is None else "document.updated",
            entity_type="document",
            entity_id=logical_id,
            entity_version=document.version,
            changed_fields=["document"],
            evidence_ids=[str(record.id)],
            payload={
                "document_version_id": str(document.id),
                "body_kind": document.body_kind,
                "relevance": metadata.get("relevance"),
            },
        )
    )
    return document


class ArxivSourceParser:
    def parse_and_upsert(self, session: Session, content: bytes, source_record: SourceRecord) -> None:
        # Validate the whole response before any business write. A truncated/drifted
        # snapshot raises a non-quarantine error, retaining raw with committed unchanged.
        documents = parse_arxiv_feed(content)
        source_record.parser_version = "arxiv-atom-v1"
        source_record.schema_version = "atom-1.0"
        for item in documents:
            upsert_document(session, item, source_record)
