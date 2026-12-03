"""Bridge existing C projection parsing to A versions, without C ORM or writes."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy.orm import Session

from pipeline.contracts import Evidence
from pipeline.neutral.documents import ParsedDocument
from pipeline.persistence.documents import upsert_document
from pipeline.persistence.models import SourceRecord
from pipeline.sources.advisory import parse_advisories
from pipeline.sources.errors import TransientCollectorError
from pipeline.sources.registry import SOURCES


class AdvisorySourceParser:
    def __init__(self, source_code: str) -> None:
        if source_code not in {"ollama_vendor", "vllm_vendor"}:
            raise ValueError("unregistered repository advisory source")
        self.source_code = source_code
        self.definition = SOURCES[source_code]

    def parse_and_upsert(self, session: Session, content: bytes, source_record: SourceRecord) -> None:
        evidence = Evidence(
            source_id=self.source_code,
            raw_sha256=source_record.content_hash,
            captured_at=datetime.now(UTC),
            parser_version="repository-advisory-v1",
            locator=self.definition.endpoint.url,
        )
        try:
            facts = parse_advisories(content, repository=self.definition.repository, evidence=evidence)
            documents = []
            for fact in facts:
                if fact.published_at is None or fact.modified_at is None:
                    raise ValueError("published advisory timestamps required")
                documents.append(
                    ParsedDocument(
                        native_id=fact.external_id,
                        document_type="advisory",
                        title=fact.title,
                        body_text=fact.body_text,
                        body_kind="full_text",
                        canonical_url=fact.url,
                        language=fact.lang,
                        published_at=fact.published_at,
                        modified_at=fact.modified_at,
                        metadata={
                            **fact.metadata,
                            "cve_ids": list(fact.cve_ids),
                            "content_scope": "published repository advisory markdown",
                            "relevance": {"decision": "review", "reason": "human review required"},
                        },
                    )
                )
        except (ValueError, TypeError, KeyError) as exc:
            # Do not quarantine an incomplete/drifted whole page and commit its
            # digest. Unknown errors still propagate through the runner unchanged.
            raise TransientCollectorError("advisory snapshot rejected; inspect retained raw") from exc
        source_record.parser_version = "repository-advisory-v1"
        source_record.schema_version = "github-repository-advisory-v1"
        for document in documents:
            upsert_document(session, document, source_record)
