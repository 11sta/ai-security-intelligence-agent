"""NVIDIA bulletin -> existing A document versions/events, no internal commit."""

from __future__ import annotations

from datetime import UTC

from sqlalchemy.orm import Session

from pipeline.contracts import Evidence
from pipeline.neutral.documents import ObservedDocument
from pipeline.parsers.nvidia_md import NVIDIA_PARSER, nvidia_document
from pipeline.persistence.documents import upsert_document
from pipeline.persistence.models import Source, SourceRecord
from pipeline.sources.errors import TransientCollectorError


class NvidiaSourceParser:
    def parse_and_upsert(self, session: Session, content: bytes, source_record: SourceRecord) -> None:
        source = session.get(Source, source_record.source_id)
        if source is None or source.code != "nvidia_psirt" or source.adapter != "nvidia_md":
            raise ValueError("exact NVIDIA source/record required")
        stamp = source_record.first_seen_at
        stamp = stamp.replace(tzinfo=UTC) if stamp.tzinfo is None else stamp
        try:
            fact = nvidia_document(
                content,
                evidence=Evidence(
                    source_id=source.code,
                    raw_sha256=source_record.content_hash,
                    captured_at=stamp,
                    parser_version=NVIDIA_PARSER,
                    locator=source_record.canonical_url or "",
                ),
            )
            if fact.external_id != source_record.native_id:
                raise ValueError("NVIDIA bulletin identity differs")
            document = ObservedDocument(
                native_id=fact.external_id,
                document_type="advisory",
                title=fact.title,
                body_text=fact.body_text,
                body_kind="full_text",
                canonical_url=fact.url,
                language=fact.lang,
                metadata={
                    **fact.metadata,
                    "relevance": {"decision": "review", "reason": "human review required"},
                    "ordering_basis": "local observation; publisher calendar dates retained separately",
                },
            )
        except (ValueError, TypeError, KeyError) as exc:
            raise TransientCollectorError("NVIDIA bulletin rejected; retain raw and pause") from exc
        source_record.parser_version = NVIDIA_PARSER
        source_record.schema_version = "nvidia-calendar-observation-v1"
        upsert_document(session, document, source_record)
