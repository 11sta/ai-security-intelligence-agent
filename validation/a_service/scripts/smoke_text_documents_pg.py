"""Registered text adapters in isolated synthetic PG only; no upstream/C writes."""

from __future__ import annotations

import asyncio
import hashlib
from datetime import UTC, datetime

from sqlalchemy import func, select

from app.config import require_isolated_test_database
from app.db import SessionLocal
from pipeline.persistence.execution import execute_source
from pipeline.persistence.models import (
    Document,
    OutboxEvent,
    Source,
    SourceCheckpoint,
    SourceRecord,
)
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.persistence.text_document import TextDocumentParser
from pipeline.persistence.write_gate import IngestionBusyError, acquire_write_gate
from pipeline.sources.http import Capture
from pipeline.sources.legacy.factory import SourcePipeline, build_pipeline
from pipeline.sources.legacy.text_document import TextDocumentCollector, TextDocumentFetcher
from pipeline.sources.registry import SOURCES
from tests.fixtures.feed_capture import rss
from tests.fixtures.policy_capture import policy_html


def verify_text_sources() -> None:
    require_isolated_test_database()
    for code in ("hf_community", "hf_blog", "cac_genai_2023"):
        policy = code == "cac_genai_2023"
        with SessionLocal.begin() as session:
            source = Source(
                code=code,
                name="Synthetic registered text",
                category="test_fixture",
                adapter="registered_document",
                enabled=True,
                config={
                    "endpoint": SOURCES[code].endpoint.url,
                    "test_data": True,
                    "implementation_status": "ready",
                    "verification_status": "sample_validated",
                },
            )
            session.add(source)
            session.flush()
            identity = source.id
            assert isinstance(
                build_pipeline(source, repo_root="data/repos").parser, TextDocumentParser
            )

        def content(version=1, *, is_policy=policy, source_code=code):
            return policy_html(version=version) if is_policy else rss(source_code, version=version)

        def selected(raw, *, is_policy=policy, source_code=code):
            response = Capture(
                raw,
                hashlib.sha256(raw).hexdigest(),
                datetime.now(UTC),
                "text/html" if is_policy else "application/rss+xml",
                link=next(iter(SOURCES[source_code].allowed_response_links), ""),
            )
            collector = TextDocumentCollector(source_code, transport=lambda _: response)
            return SourcePipeline(
                collector, TextDocumentFetcher(collector), TextDocumentParser(source_code)
            )

        async def run(raw, *, source_code=code, make_components=selected):
            with SessionLocal() as session:
                return await execute_source(
                    session,
                    source_code,
                    raw_store=RawEvidenceStore(),
                    repo_root="data/repos",
                    live=True,
                    write_local=True,
                    include_test_data=True,
                    components=make_components(raw),
                )

        assert asyncio.run(run(content())).status == "completed"
        assert asyncio.run(run(content())).records_fetched == 0
        assert asyncio.run(run(content(2))).status == "completed"
        with SessionLocal() as session:
            documents = list(
                session.scalars(
                    select(Document)
                    .where(Document.source_id == identity)
                    .order_by(Document.version)
                )
            )
            assert [row.version for row in documents] == [1, 2]
            assert all(row.updated_at is None for row in documents)
            assert all(row.body_kind == ("full_text" if policy else "excerpt") for row in documents)
            assert len({row.source_record_id for row in documents}) == 2
            assert (
                session.scalar(
                    select(func.count())
                    .select_from(OutboxEvent)
                    .where(OutboxEvent.entity_id == documents[0].logical_id)
                )
                == 2
            )
            cursor = session.scalar(
                select(SourceCheckpoint).where(SourceCheckpoint.source_id == identity)
            ).committed_cursor
        # Two overlapping real PG transactions, no sleeps, retries or new locks.
        with SessionLocal() as blocker:
            acquire_write_gate(blocker)
            try:
                asyncio.run(run(content(3)))
            except IngestionBusyError:
                pass
            else:
                raise AssertionError("contending writer did not raise the existing busy contract")
            assert (
                blocker.scalar(
                    select(func.count()).select_from(Document).where(Document.source_id == identity)
                )
                == 2
            )
            assert (
                blocker.scalar(
                    select(func.count())
                    .select_from(SourceRecord)
                    .where(SourceRecord.source_id == identity)
                )
                == 2
            )
            assert (
                blocker.scalar(
                    select(SourceCheckpoint).where(SourceCheckpoint.source_id == identity)
                ).committed_cursor
                == cursor
            )
            blocker.rollback()
        assert asyncio.run(run(content(3))).status == "completed"
        with SessionLocal() as session:
            cursor = session.scalar(
                select(SourceCheckpoint).where(SourceCheckpoint.source_id == identity)
            ).committed_cursor
        bad = (
            content(4).replace(b"id=BodyLabel", b"id=WrongBody")
            if policy
            else content(4).replace(b"</rss>", b"")
        )
        result = asyncio.run(run(bad))
        assert result.status == "failed" and result.records_quarantined == 0
        with SessionLocal() as session:
            assert (
                session.scalar(
                    select(SourceCheckpoint).where(SourceCheckpoint.source_id == identity)
                ).committed_cursor
                == cursor
            )
            assert (
                session.scalar(
                    select(func.count()).select_from(Document).where(Document.source_id == identity)
                )
                == 3
            )
            retained = session.scalar(
                select(SourceRecord).where(
                    SourceRecord.source_id == identity, SourceRecord.processed.is_(False)
                )
            )
            assert retained is not None and retained.status == "stored"
    from scripts.smoke_cycle_postprocess_pg import verify_cycle_postprocess

    verify_cycle_postprocess()
    print(
        "PASS registered text: three synthetic sources/raw/versions/Outbox/unknown dates; two PG transactions busy/release; malformed snapshot retained without cursor advance"
    )
