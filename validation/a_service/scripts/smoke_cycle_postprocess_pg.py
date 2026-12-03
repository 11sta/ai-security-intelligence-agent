"""Synthetic Check Point → explicit CNA → checked Job on isolated PostgreSQL."""

from __future__ import annotations

import asyncio
import hashlib
import json
from datetime import UTC, datetime
from html import escape
from pathlib import Path
from uuid import uuid4

from sqlalchemy import select, text
from sqlalchemy.engine import make_url

from app.config import get_settings, require_isolated_test_database
from app.db import SessionLocal
from pipeline.cycle import run_cycle
from pipeline.delivery import DeliveryJob, _verify_quality
from pipeline.persistence.cve5_parser_adapter import CVE5SourceParser
from pipeline.persistence.models import Document, Source, SourceCheckpoint
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.persistence.text_document import TextDocumentParser
from pipeline.postprocess import prepare_cycle_quality
from pipeline.sources.http import Capture
from pipeline.sources.legacy.cna_api import CNA_CODE, CNA_ENDPOINT, CnaApiCollector, CnaApiFetcher
from pipeline.sources.legacy.factory import SourcePipeline
from pipeline.sources.legacy.text_document import TextDocumentCollector, TextDocumentFetcher
from pipeline.sources.registry import SOURCES
from pipeline.storage import EvidenceStore

CHECKPOINT_CODE = "checkpoint_ai_research"
IDENTITY = "CVE-2026-12345"


def _rss_fixture() -> bytes:
    body = escape(f"<p>Synthetic Check Point item mentions {IDENTITY}.</p>")
    return f"""<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom"
      xmlns:dc="http://purl.org/dc/elements/1.1/"><channel>
      <title>Synthetic publisher feed</title>
      <link>https://research.checkpoint.com/category/ai-research/</link>
      <description>Synthetic fixture only</description>
      <atom:link rel="self" href="https://research.checkpoint.com/category/ai-research/feed/"
        type="application/rss+xml"/>
      <item><guid isPermaLink="false">checkpoint-synthetic-12345</guid>
      <title>Synthetic publisher item</title>
      <link>https://research.checkpoint.com/2026/synthetic-ai-research/</link>
      <description>{body}</description><dc:creator>Synthetic Author</dc:creator>
      <pubDate>Thu, 01 Jan 2026 00:00:00 GMT</pubDate></item>
      </channel></rss>""".encode()


def _cna_fixture() -> dict[str, object]:
    return {
        "dataVersion": "5.1",
        "cveMetadata": {
            "cveId": IDENTITY,
            "state": "PUBLISHED",
            "dateUpdated": datetime(2026, 1, 1, tzinfo=UTC).isoformat(),
        },
        "containers": {
            "cna": {
                "title": "Synthetic title",
                "descriptions": [{"lang": "en", "value": "Synthetic CNA evidence."}],
                "affected": [
                    {
                        "vendor": "synthetic",
                        "product": "package",
                        "versions": [{"status": "affected", "version": "<3.14.0"}],
                    }
                ],
            }
        },
    }


def _target_fingerprint() -> str:
    url = make_url(get_settings().database_url)
    return hashlib.sha256(
        json.dumps([url.drivername, url.host, url.port, url.database, url.username]).encode()
    ).hexdigest()


def verify_cycle_postprocess() -> None:
    require_isolated_test_database()
    target = _target_fingerprint()
    request = "pg-checkpoint-" + uuid4().hex
    store = EvidenceStore(Path.cwd())
    raw_store = RawEvidenceStore()
    now = datetime.now(UTC)

    content = _rss_fixture()
    text_capture = Capture(
        content,
        hashlib.sha256(content).hexdigest(),
        now,
        "application/rss+xml",
        link='<https://research.checkpoint.com/category/ai-research/>; rel="canonical"',
    )
    text_collector = TextDocumentCollector(CHECKPOINT_CODE, transport=lambda _: text_capture)
    text_components = SourcePipeline(
        text_collector,
        TextDocumentFetcher(text_collector),
        TextDocumentParser(CHECKPOINT_CODE),
    )

    payload = json.dumps(_cna_fixture()).encode()
    cna_capture = Capture(payload, hashlib.sha256(payload).hexdigest(), now, "application/json")
    cna_collector = CnaApiCollector((IDENTITY,), store=store, transport=lambda _: cna_capture)
    cna_components = SourcePipeline(cna_collector, CnaApiFetcher(cna_collector), CVE5SourceParser())

    with SessionLocal.begin() as session:
        source_specs = (
            (
                CHECKPOINT_CODE,
                "Checkpoint AI Research (isolated synthetic acceptance)",
                "blog",
                "registered_document",
                SOURCES[CHECKPOINT_CODE].endpoint.url,
            ),
            (
                CNA_CODE,
                "CVE Program (isolated synthetic acceptance)",
                "cve",
                "cve_api_v5",
                CNA_ENDPOINT,
            ),
        )
        for code, name, category, adapter, endpoint in source_specs:
            source = session.scalar(select(Source).where(Source.code == code))
            if source is None:
                source = Source(code=code, name=name, category=category, adapter=adapter)
                session.add(source)
            source.name = name
            source.category = category
            source.adapter = adapter
            source.enabled = True
            source.config = {
                "endpoint": endpoint,
                "implementation_status": "ready",
                "verification_status": "sample_validated",
            }

    with SessionLocal() as session:
        article, cycle_path, cycle_sha = asyncio.run(
            run_cycle(
                session,
                source_code=CHECKPOINT_CODE,
                batch=request,
                target_sha256=target,
                raw_store=raw_store,
                repo_root="data/repos",
                store=store,
                live=True,
                write_local=True,
                components=text_components,
            )
        )
    assert article["result"]["status"] == "completed" and article["references_complete"]
    assert len(article["records"]) == 1 and article["records"][0]["processed"] is True

    with SessionLocal() as session:
        result = asyncio.run(
            prepare_cycle_quality(
                session,
                store=store,
                raw_store=raw_store,
                repo_root="data/repos",
                relative=cycle_path,
                receipt_sha256=cycle_sha,
                target_sha256=target,
                request=request,
                cna_source_code=CNA_CODE,
                live=True,
                write_local=True,
                cna_components=cna_components,
            )
        )
        cna_source = session.scalar(select(Source).where(Source.code == CNA_CODE))
        article_source = session.scalar(select(Source).where(Source.code == CHECKPOINT_CODE))
        assert cna_source is not None and article_source is not None
        checkpoint = session.scalar(
            select(SourceCheckpoint).where(SourceCheckpoint.source_id == cna_source.id)
        )
        article_document = session.scalar(
            select(Document).where(Document.source_id == article_source.id)
        )
        assert checkpoint is not None and checkpoint.committed_cursor is not None
        assert article_document is not None and article_document.document_metadata["cve_ids"] == [
            IDENTITY
        ]
        assert session.scalar(text("SELECT to_regclass('public.cves')")) is None
        assert session.scalar(text("SELECT to_regclass('public.cve_documents')")) is None

    assert result["state"] == "QUALITY_JOB_READY"
    report = json.loads(store.read_review(result["receipt"], result["receipt_sha256"]))
    job = DeliveryJob.model_validate_json(store.read_review(report["job"], report["job_sha256"]))
    _verify_quality(store, job, required=True)
    assert job.batch.source.id == CHECKPOINT_CODE
    assert job.batch.documents[0].cve_ids == (IDENTITY,)
    assert [row.cve_id for row in job.batch.cves] == [IDENTITY]
    assert report["c_written"] is False and report["human_quality"] is None
    print("PASS isolated PG Check Point → official CNA dependency → checked Job; no C write")


if __name__ == "__main__":
    verify_cycle_postprocess()
