"""Fixed Feed/policy C parsing -> A observations, no C ORM or internal commit."""

from __future__ import annotations

from datetime import UTC
from xml.etree.ElementTree import ParseError

from defusedxml.common import DefusedXmlException
from sqlalchemy.orm import Session

from pipeline.contracts import Evidence
from pipeline.neutral.documents import ObservedDocument
from pipeline.persistence.documents import upsert_document
from pipeline.persistence.models import Source, SourceRecord
from pipeline.sources.errors import TransientCollectorError
from pipeline.sources.feed import parse_feed
from pipeline.sources.legacy.text_document import TEXT_SOURCES
from pipeline.sources.policy import parse_policy_html
from pipeline.sources.registry import SOURCES
from pipeline.sources.standard_pdf import PDF_PARSER, parse_standard_pdf


class TextDocumentParser:
    def __init__(self, source_code: str) -> None:
        if source_code not in TEXT_SOURCES:
            raise ValueError("unregistered text parser")
        self.source_code = source_code
        self.definition = SOURCES[source_code]

    def parse_and_upsert(self, session: Session, content: bytes, source_record: SourceRecord) -> None:
        source = session.get(Source, source_record.source_id)
        if source is None or source.code != self.source_code:
            raise ValueError("text source/record identity mismatch")
        stamp = source_record.first_seen_at
        stamp = stamp.replace(tzinfo=UTC) if stamp.tzinfo is None else stamp
        evidence = Evidence(
            source_id=self.source_code,
            raw_sha256=source_record.content_hash,
            captured_at=stamp,
            parser_version=PDF_PARSER if self.definition.parser == "standard_pdf" else "registered-text-v1",
            locator=self.definition.endpoint.url,
        )
        try:
            policy = self.definition.feed_policy
            facts = (
                parse_standard_pdf(content, evidence=evidence)
                if self.definition.parser == "standard_pdf"
                else parse_feed(content, evidence=evidence, doc_type=policy.doc_type, policy=policy)
                if policy is not None
                else parse_policy_html(content, evidence=evidence)
            )
            documents = tuple(
                ObservedDocument(
                    native_id=fact.external_id,
                    document_type=fact.doc_type,
                    title=fact.title,
                    summary=fact.summary,
                    body_text=fact.body_text,
                    body_kind=fact.body_kind,
                    canonical_url=fact.url,
                    language=fact.lang,
                    published_at=fact.published_at,
                    modified_at=fact.modified_at,
                    metadata={
                        **fact.metadata,
                        "cve_ids": list(fact.cve_ids),
                        "source_author": fact.author,
                        "ordering_basis": "local observation; upstream modified time may be unknown",
                        "relevance": {"decision": "review", "reason": "human review required"},
                    },
                )
                for fact in facts
            )
        except (ValueError, TypeError, KeyError, ParseError, DefusedXmlException) as exc:
            raise TransientCollectorError("text snapshot rejected; inspect retained raw") from exc
        source_record.parser_version = evidence.parser_version
        source_record.schema_version = (
            "nist-pdf-page-observation-v1"
            if self.definition.parser == "standard_pdf"
            else "registered-text-observation-v1"
        )
        for document in documents:
            upsert_document(session, document, source_record)
