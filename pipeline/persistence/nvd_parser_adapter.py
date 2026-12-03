"""Wire the pure NVD parser into the runner's ``SourceParser`` protocol.

The runner invokes this **once per CVE** (each ``CollectedItem`` is a single CVE's
canonical JSON slice), so ``content`` is one vulnerability object. The pure parser
(:mod:`app.parsers.nvd`) turns it into the neutral contract; this thin adapter is the
only piece that touches a ``Session``.
"""

from __future__ import annotations

from sqlalchemy.orm import Session

from pipeline.persistence.field_review import NVD_REVIEW_PARSER, persist_review, reviewed_item
from pipeline.persistence.models import SourceRecord
from pipeline.persistence.nvd_upsert import upsert_nvd_item
from pipeline.relevance.service import RelevanceService


class NvdSourceParser:
    """Adapts the pure NVD parser to the runner's SourceParser protocol."""

    def __init__(self, relevance: RelevanceService | None = None) -> None:
        self.relevance = relevance

    def parse_and_upsert(
        self,
        session: Session,
        content: bytes,
        source_record: SourceRecord,
    ) -> None:
        item, review = reviewed_item(session, content, source_record, format="nvd")
        source_record.source_published_at = item.published_at
        source_record.source_modified_at = item.modified_at
        source_record.parser_version = NVD_REVIEW_PARSER
        source_record.schema_version = "2.0"
        vulnerability = upsert_nvd_item(session, item, source_record)
        if review is not None:
            persist_review(session, review=review, record=source_record, entity=vulnerability)
        if self.relevance is not None:
            self.relevance.assess_and_persist(session, item, source_record, vulnerability)


__all__ = ["NvdSourceParser"]
