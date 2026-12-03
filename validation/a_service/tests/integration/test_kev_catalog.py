"""Collector + end-to-end runner tests for the CISA KEV catalog pipeline.

The HTTP transport is injected as a fake so the content-hash incremental flow
(plus the optional 304 short-circuit) is exercised deterministically with no
network. The DB is in-memory SQLite.
"""

from __future__ import annotations

import json

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.collectors.kev_catalog import HttpResult, KevCatalogCollector, KevCatalogFetcher
from app.ingestion import checkpoint as checkpoint_api
from app.ingestion.checkpoint import get_checkpoint
from app.ingestion.kev_parser_adapter import KevSourceParser
from app.ingestion.runner import IngestionRunner
from app.models import OutboxEvent, RiskMetric, Source, SourceRecord, Vulnerability
from app.storage.raw_store import RawEvidenceStore


def _catalog(entries: list[dict], *, version: str = "2026.09.27") -> bytes:
    return json.dumps(
        {
            "title": "CISA Catalog of Known Exploited Vulnerabilities",
            "catalogVersion": version,
            "dateReleased": "2026-09-27T00:00:00.000Z",
            "count": len(entries),
            "vulnerabilities": entries,
        }
    ).encode()


def _entry(cve_id: str, **overrides) -> dict:
    base = {
        "cveID": cve_id,
        "vendorProject": "Acme",
        "product": "Widget",
        "vulnerabilityName": "Acme Widget RCE",
        "dateAdded": "2024-01-15",
        "shortDescription": "RCE in Widget",
        "requiredAction": "Apply patch",
        "dueDate": "2024-02-05",
        "knownRansomwareCampaignUse": "Known",
        "notes": "",
        "cwes": ["CWE-79"],
    }
    base.update(overrides)
    return base


class _FakeTransport:
    """Stateful fake: records the If-None-Match value and returns a scripted response."""

    def __init__(self, responses: list[HttpResult]) -> None:
        self._responses = list(responses)
        self.calls: list[str | None] = []

    def __call__(self, url: str, etag: str | None) -> HttpResult:
        self.calls.append(etag)
        return self._responses.pop(0)


@pytest.fixture()
def source(session: Session) -> Source:
    s = Source(
        code="cisa_kev",
        name="CISA KEV",
        category="exploitation_intelligence",
        adapter="cisa_kev_json",
        config={"endpoint": "https://example.invalid/kev.json"},
    )
    session.add(s)
    session.commit()
    session.refresh(s)
    return s


def _runner(session: Session, raw_root: str) -> IngestionRunner:
    return IngestionRunner(session, RawEvidenceStore(raw_root), parser=KevSourceParser())


def _vuln_count(session: Session) -> int:
    return session.scalar(select(func.count()).select_from(Vulnerability))


def _kev_metrics(session: Session) -> list[RiskMetric]:
    return list(session.scalars(select(RiskMetric).where(RiskMetric.metric_type == "KEV")).all())


def _events(session: Session) -> list[OutboxEvent]:
    return list(session.scalars(select(OutboxEvent).order_by(OutboxEvent.created_at)).all())


@pytest.mark.asyncio
async def test_bootstrap_creates_entities_and_kev_metrics(session, source, tmp_path):
    body = _catalog([_entry("CVE-2024-1708"), _entry("CVE-2023-1234")])
    transport = _FakeTransport(
        [HttpResult(200, body, etag='"v1"', last_modified="Mon, 27 Sep 2026 00:00:00 GMT")]
    )
    collector = KevCatalogCollector("https://example.invalid/kev.json", transport=transport)

    result = await _runner(session, str(tmp_path)).run_source(
        "cisa_kev", collector, KevCatalogFetcher(collector)
    )

    assert result.status == "completed"
    assert result.records_new == 1  # one catalog snapshot source_record
    assert _vuln_count(session) == 2
    assert len(_kev_metrics(session)) == 2

    # checkpoint: cursor is the content digest, etag is persisted for audit only
    cp = get_checkpoint(session, source, "catalog_etag")
    assert cp.committed_cursor.startswith("sha256:")
    assert cp.etag == '"v1"'

    types = [e.event_type for e in _events(session)]
    assert types.count("kev.added") == 2


@pytest.mark.asyncio
async def test_304_is_noop_and_passes_etag(session, source, tmp_path):
    # A server that DOES honour If-None-Match returns 304; the collector must still
    # treat it as a no-op and the runner must pass the persisted etag on the request.
    transport = _FakeTransport(
        [HttpResult(200, _catalog([_entry("CVE-1")]), etag='"v1"', last_modified=None)]
    )
    collector = KevCatalogCollector("https://example.invalid/kev.json", transport=transport)
    r1 = await _runner(session, str(tmp_path)).run_source(
        "cisa_kev", collector, KevCatalogFetcher(collector)
    )
    assert r1.status == "completed"

    # Second run: transport returns 304. The runner must pass the persisted etag.
    transport2 = _FakeTransport([HttpResult(304, b"", etag='"v1"', last_modified=None)])
    collector2 = KevCatalogCollector("https://example.invalid/kev.json", transport=transport2)
    r2 = await _runner(session, str(tmp_path)).run_source(
        "cisa_kev", collector2, KevCatalogFetcher(collector2)
    )

    assert r2.status == "completed"
    assert r2.successful_noop is True
    # The conditional request carried the previously persisted etag.
    assert transport2.calls[0] == '"v1"'
    # No new entities/metrics beyond the first run.
    assert _vuln_count(session) == 1
    assert len(_kev_metrics(session)) == 1


@pytest.mark.asyncio
async def test_200_reemission_dedupes_unchanged_entries(session, source, tmp_path):
    # Same catalog body emitted twice (same content hash) must not create duplicates.
    body = _catalog([_entry("CVE-2024-1708")])
    transport = _FakeTransport(
        [
            HttpResult(200, body, etag='"v1"', last_modified=None),
            HttpResult(200, body, etag='"v1"', last_modified=None),
        ]
    )
    collector = KevCatalogCollector("https://example.invalid/kev.json", transport=transport)
    runner = _runner(session, str(tmp_path))

    r1 = await runner.run_source("cisa_kev", collector, KevCatalogFetcher(collector))
    assert r1.status == "completed"

    # reset committed cursor to force re-collection of the same body
    cp = get_checkpoint(session, source, "catalog_etag")
    checkpoint_api.commit_processing(session, cp, committed_cursor=None)  # type: ignore[arg-type]
    session.commit()

    r2 = await runner.run_source("cisa_kev", collector, KevCatalogFetcher(collector))
    assert r2.status == "completed"
    # content hash identical -> the source_record is a duplicate; no new entity/event.
    assert _vuln_count(session) == 1
    assert len(_kev_metrics(session)) == 1


@pytest.mark.asyncio
async def test_parser_failure_keeps_raw_and_no_forward(session, source, tmp_path):
    class _BrokenParser:
        def parse_and_upsert(self, session, content, source_record):
            raise RuntimeError("boom")

    body = _catalog([_entry("CVE-2024-1708")])
    transport = _FakeTransport([HttpResult(200, body, etag='"v1"', last_modified=None)])
    collector = KevCatalogCollector("https://example.invalid/kev.json", transport=transport)
    runner = IngestionRunner(session, RawEvidenceStore(str(tmp_path)), parser=_BrokenParser())

    result = await runner.run_source("cisa_kev", collector, KevCatalogFetcher(collector))

    assert result.status == "failed"
    cp = get_checkpoint(session, source, "catalog_etag")
    assert cp.committed_cursor is None  # not advanced
    # raw evidence persisted despite parser failure
    records = list(session.scalars(select(SourceRecord)).all())
    assert len(records) >= 1


@pytest.mark.asyncio
async def test_catalog_version_change_creates_new_record(session, source, tmp_path):
    # Different catalog content (a new CVE added) -> new content hash -> new record.
    t1 = _FakeTransport(
        [
            HttpResult(
                200,
                _catalog([_entry("CVE-1")], version="2026.09.27"),
                etag='"v1"',
                last_modified=None,
            )
        ]
    )
    c1 = KevCatalogCollector("https://example.invalid/kev.json", transport=t1)
    runner = _runner(session, str(tmp_path))
    await runner.run_source("cisa_kev", c1, KevCatalogFetcher(c1))
    assert _vuln_count(session) == 1
    c1_checkpoint = get_checkpoint(session, source, "catalog_etag").committed_cursor

    t2 = _FakeTransport(
        [
            HttpResult(
                200,
                _catalog([_entry("CVE-1"), _entry("CVE-2")], version="2026.09.28"),
                etag='"v2"',
                last_modified=None,
            )
        ]
    )
    c2 = KevCatalogCollector("https://example.invalid/kev.json", transport=t2)
    await runner.run_source("cisa_kev", c2, KevCatalogFetcher(c2))

    assert _vuln_count(session) == 2
    cp = get_checkpoint(session, source, "catalog_etag")
    assert cp.committed_cursor.startswith("sha256:")
    # the new digest differs from the first run's (content actually changed)
    assert cp.committed_cursor != c1_checkpoint
