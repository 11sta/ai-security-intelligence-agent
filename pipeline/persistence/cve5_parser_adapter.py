"""Wire the CVE v5 parser into the ingestion runner's ``SourceParser`` protocol.

The parser itself (``app.parsers.cve5``) is a pure function; this thin adapter is the
only piece that talks to a ``Session``, and it does exactly two things in order:

1. parse the raw bytes into a :class:`ParsedIntelItem`,
2. apply it via :func:`app.ingestion.upsert.upsert_cve`.

The runner guarantees the raw evidence and the ``SourceRecord`` are already persisted
before this is called.
"""

from __future__ import annotations

from sqlalchemy.orm import Session

from pipeline.parsers.cve5 import CVE5_PARSER_VERSION
from pipeline.persistence.field_review import persist_review, reviewed_item
from pipeline.persistence.models import SourceRecord
from pipeline.persistence.upsert import upsert_cve
from pipeline.relevance.service import RelevanceService


class CVE5SourceParser:
    """Adapts the pure CVE5 parser to the runner's SourceParser protocol."""

    def __init__(self, relevance: RelevanceService | None = None) -> None:
        self.relevance = relevance

    def parse_and_upsert(
        self,
        session: Session,
        content: bytes,
        source_record: SourceRecord,
    ) -> None:
        item, review = reviewed_item(session, content, source_record, format="cna")
        source_record.source_published_at = item.published_at
        source_record.source_modified_at = item.modified_at
        source_record.parser_version = CVE5_PARSER_VERSION
        source_record.schema_version = str(item.metadata.get("data_version") or "5.x")
        vulnerability = upsert_cve(session, item, source_record)
        if review is not None:
            persist_review(session, review=review, record=source_record, entity=vulnerability)
        if self.relevance is not None:
            self.relevance.assess_and_persist(session, item, source_record, vulnerability)


__all__ = ["CVE5SourceParser"]
