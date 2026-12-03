"""Collector + end-to-end runner tests for the NVD API 2.0 pipeline.

The HTTP transport is injected as a fake so pagination, windowing, no-op and failure
paths are exercised deterministically with no network. The DB is in-memory SQLite.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlparse

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.collectors.errors import TransientCollectorError
from app.collectors.factory import build_pipeline
from app.collectors.nvd_api import NvdApiFetcher, NvdApiV2Collector, NvdHttpResult
from app.ingestion.checkpoint import get_checkpoint
from app.ingestion.nvd_parser_adapter import NvdSourceParser
from app.ingestion.runner import IngestionRunner
from app.models import (
    AffectedProduct,
    FieldAssertion,
    Identifier,
    OutboxEvent,
    RiskMetric,
    Source,
    Vulnerability,
)
from app.storage.raw_store import RawEvidenceStore

FIXED_NOW = datetime(2026, 9, 27, 12, 0, 0, tzinfo=UTC)
ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _vuln(cve_id: str, *, score: float = 9.8) -> dict:
    return {
        "cve": {
            "id": cve_id,
            "sourceIdentifier": "nvd@nist.gov",
            "published": "2026-09-27T08:00:00.000",
            "lastModified": "2026-09-27T09:00:00.000",
            "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value": f"Description for {cve_id}"}],
            "metrics": {
                "cvssMetricV31": [
                    {
                        "source": "nvd@nist.gov",
                        "type": "Primary",
                        "cvssData": {
                            "version": "3.1",
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            "baseScore": score,
                        },
                    }
                ]
            },
            "weaknesses": [
                {
                    "source": "nvd@nist.gov",
                    "type": "Primary",
                    "description": [{"lang": "en", "value": "CWE-79"}],
                }
            ],
            "configurations": [
                {
                    "nodes": [
                        {
                            "operator": "OR",
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*",
                                }
                            ],
                        }
                    ]
                }
            ],
            "references": [{"url": f"https://example.com/{cve_id}", "source": "nvd@nist.gov"}],
        }
    }


def _page(
    vulns: list[dict], *, total: int | None = None, start: int = 0, per_page: int = 2000
) -> bytes:
    return json.dumps(
        {
            "resultsPerPage": per_page,
            "startIndex": start,
            "totalResults": total if total is not None else len(vulns),
            "vulnerabilities": list(vulns),
        }
    ).encode()


class _FakeTransport:
    """Scripted transport; records the (url, headers) of every call."""

    def __init__(self, responses: list) -> None:
        self._responses = list(responses)
        self.calls: list[tuple[str, dict[str, str]]] = []

    def __call__(self, url: str, headers: dict[str, str]) -> NvdHttpResult:
        self.calls.append((url, dict(headers)))
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


class _WindowedTransport:
    """Answer by *requested window*, so bisection can be exercised for real.

    A scripted transport cannot verify splitting: it would run out of scripted
    responses before the collector had a chance to re-query a narrower slice. This
    transport derives the page from ``lastModStartDate``/``lastModEndDate`` instead,
    which is exactly how NVD behaves.
    """

    def __init__(self, stamps: list[tuple[str, datetime]]) -> None:
        self._stamps = list(stamps)
        self.calls: list[tuple[str, dict[str, str]]] = []

    def __call__(self, url: str, headers: dict[str, str]) -> NvdHttpResult:
        self.calls.append((url, dict(headers)))
        query = parse_qs(urlparse(url).query)
        start = datetime.fromisoformat(query["lastModStartDate"][0])
        end = datetime.fromisoformat(query["lastModEndDate"][0])
        index = int(query["startIndex"][0])
        per_page = int(query["resultsPerPage"][0])
        inside = [cid for cid, at in self._stamps if start <= at <= end]
        page = inside[index : index + per_page]
        return NvdHttpResult(
            200,
            _page(
                [_vuln(cid) for cid in page],
                total=len(inside),
                start=index,
                per_page=per_page,
            ),
        )


@pytest.fixture()
def source(session: Session) -> Source:
    s = Source(
        code="nvd",
        name="National Vulnerability Database",
        category="vulnerability_analysis",
        adapter="nvd_api_v2",
        config={
            "endpoint": ENDPOINT,
            "overlap_seconds": 600,
            "rate_limit": {"max_requests_per_minute": 5, "max_concurrency": 1},
        },
    )
    session.add(s)
    session.commit()
    session.refresh(s)
    return s


def _collector(
    transport: _FakeTransport,
    *,
    now: datetime = FIXED_NOW,
    results_per_page: int = 2000,
    max_pages: int = 20,
    api_key: str | None = None,
) -> NvdApiV2Collector:
    return NvdApiV2Collector(
        ENDPOINT,
        api_key=api_key,
        transport=transport,
        results_per_page=results_per_page,
        overlap_seconds=600,
        bootstrap_hours=24,
        max_pages=max_pages,
        min_interval_seconds=0,
        now=lambda: now,
    )


def _runner(session: Session, tmp_path) -> IngestionRunner:
    return IngestionRunner(session, RawEvidenceStore(str(tmp_path)), parser=NvdSourceParser())


def _events(session: Session) -> list[OutboxEvent]:
    return list(session.scalars(select(OutboxEvent)).all())


@pytest.mark.asyncio
async def test_bootstrap_writes_assertions_metrics_and_products(session, source, tmp_path):
    transport = _FakeTransport(
        [NvdHttpResult(200, _page([_vuln("CVE-2026-1001"), _vuln("CVE-2026-1002")]))]
    )
    collector = _collector(transport)

    result = await _runner(session, str(tmp_path)).run_source(
        "nvd", collector, NvdApiFetcher(collector)
    )

    assert result.status == "completed"
    assert result.records_new == 2  # one source_record per CVE

    vuln = session.scalar(
        select(Vulnerability).where(Vulnerability.canonical_cve == "CVE-2026-1001")
    )
    assert vuln is not None
    # identity fields stay NULL — NVD must not own them
    assert vuln.title is None
    assert vuln.summary is None

    assertions = list(
        session.scalars(
            select(FieldAssertion).where(FieldAssertion.vulnerability_id == vuln.id)
        ).all()
    )
    fields = {a.field_name for a in assertions}
    assert {"summary", "vuln_status", "cwe", "references"} <= fields
    assert all(a.is_current for a in assertions)
    assert all(a.source_name == "nvd" for a in assertions)

    assert (
        session.scalar(
            select(func.count())
            .select_from(RiskMetric)
            .where(RiskMetric.vulnerability_id == vuln.id)
        )
        == 1
    )
    assert (
        session.scalar(
            select(func.count())
            .select_from(AffectedProduct)
            .where(AffectedProduct.vulnerability_id == vuln.id)
        )
        == 1
    )

    types = [e.event_type for e in _events(session)]
    assert types.count("nvd.added") == 2
    assert all(t.startswith("nvd.") for t in types)


@pytest.mark.asyncio
async def test_pagination_collects_every_page(session, source, tmp_path):
    transport = _FakeTransport(
        [
            NvdHttpResult(200, _page([_vuln("CVE-2026-2001")], total=2, start=0, per_page=1)),
            NvdHttpResult(200, _page([_vuln("CVE-2026-2002")], total=2, start=1, per_page=1)),
        ]
    )
    collector = _collector(transport, results_per_page=1)

    result = await _runner(session, str(tmp_path)).run_source(
        "nvd", collector, NvdApiFetcher(collector)
    )

    assert result.status == "completed"
    assert result.records_new == 2
    assert len(transport.calls) == 2


@pytest.mark.asyncio
async def test_empty_window_is_noop_and_still_advances_cursor(session, source, tmp_path):
    runner = _runner(session, str(tmp_path))

    t1 = _FakeTransport([NvdHttpResult(200, _page([_vuln("CVE-2026-3001")]))])
    c1 = _collector(t1)
    r1 = await runner.run_source("nvd", c1, NvdApiFetcher(c1))
    assert r1.status == "completed"

    first = get_checkpoint(session, source, "modified_window").committed_cursor
    assert first is not None

    later = FIXED_NOW + timedelta(hours=2)
    t2 = _FakeTransport([NvdHttpResult(200, _page([], total=0))])
    c2 = _collector(t2, now=later)
    r2 = await runner.run_source("nvd", c2, NvdApiFetcher(c2))

    assert r2.status == "completed"
    assert r2.successful_noop is True
    # The whole point: an empty window must still move the cursor forward, otherwise
    # the window grows on every run until it exceeds NVD's 120-day limit.
    cursor = get_checkpoint(session, source, "modified_window").committed_cursor
    assert cursor != first
    assert cursor.startswith("2026-09-27T14:00:00")


@pytest.mark.asyncio
async def test_transient_failure_keeps_cursor_behind(session, source, tmp_path):
    transport = _FakeTransport([TransientCollectorError("upstream down")])
    collector = _collector(transport)

    result = await _runner(session, str(tmp_path)).run_source(
        "nvd", collector, NvdApiFetcher(collector)
    )

    assert result.status == "failed"
    assert get_checkpoint(session, source, "modified_window").committed_cursor is None


@pytest.mark.asyncio
async def test_dense_window_is_bisected_and_completed(session, source, tmp_path):
    """A slice needing more pages than the budget is split, not failed.

    Replaces the previous contract ("any oversize window fails the run"). Failing was
    unrecoverable: the next run re-read the same window and failed identically, so a
    dense window could never advance the cursor. Splitting covers the same time span
    with narrower queries, and the boundary overlap is deduplicated.
    """
    base = FIXED_NOW - timedelta(hours=24)
    stamps = [(f"CVE-2026-6{i:03d}", base + timedelta(minutes=i)) for i in range(25)]
    transport = _WindowedTransport(stamps)
    collector = _collector(transport, results_per_page=1, max_pages=3)

    result = await _runner(session, str(tmp_path)).run_source(
        "nvd", collector, NvdApiFetcher(collector)
    )

    assert result.status == "completed"
    assert result.records_new == 25
    # One flat scan would need 25 pages against a 3-page budget; only bisection
    # can finish this window.
    assert len(transport.calls) > 3
    assert get_checkpoint(session, source, "modified_window").committed_cursor is not None


@pytest.mark.asyncio
async def test_window_refuses_to_advance_when_bisection_cannot_help(session, source, tmp_path):
    """Density that survives every split must still block the cursor, never truncate."""
    base = FIXED_NOW - timedelta(hours=24)
    # All five share one instant, so no split can reduce a slice below five items.
    stamps = [(f"CVE-2026-7{i:03d}", base) for i in range(5)]
    transport = _WindowedTransport(stamps)
    collector = _collector(transport, results_per_page=1, max_pages=1)

    result = await _runner(session, str(tmp_path)).run_source(
        "nvd", collector, NvdApiFetcher(collector)
    )

    assert result.status == "failed"
    assert get_checkpoint(session, source, "modified_window").committed_cursor is None


@pytest.mark.asyncio
async def test_stale_cursor_advances_one_bounded_slice(session, source, tmp_path):
    """A cursor older than 120 days must advance a slice, not jump to the newest range.

    Jumping to ``now - 120 days`` used to drop everything between the stale cursor and
    the clamp point without leaving a gap marker. Advancing from the cursor keeps the
    whole span coverable by successive runs.
    """
    stale = (FIXED_NOW - timedelta(days=200)).isoformat()
    transport = _WindowedTransport([])
    collector = _collector(transport)

    batch = await collector.collect(stale)

    assert batch.successful_noop is True
    assert collector.last_window is not None
    start, end = collector.last_window
    assert end < FIXED_NOW, "must not jump to the newest range"
    assert end - start == timedelta(days=120), "one full request range per run"
    # The next run starts where this one stopped, so the backlog shrinks monotonically.
    assert (FIXED_NOW - end) == timedelta(days=80, seconds=600)


@pytest.mark.asyncio
async def test_identity_fields_are_not_overwritten(session, source, tmp_path):
    # Seed an entity exactly as the identity source (cve_project) would.
    vuln = Vulnerability(
        canonical_cve="CVE-2026-5001",
        title="Original Title",
        summary="original summary",
        status="active",
    )
    session.add(vuln)
    session.flush()
    session.add(
        Identifier(
            vulnerability_id=vuln.id,
            identifier_type="CVE",
            identifier_value="CVE-2026-5001",
            relation_type="primary",
            confidence=1.0,
        )
    )
    session.commit()

    transport = _FakeTransport([NvdHttpResult(200, _page([_vuln("CVE-2026-5001")]))])
    collector = _collector(transport)
    await _runner(session, str(tmp_path)).run_source("nvd", collector, NvdApiFetcher(collector))

    session.refresh(vuln)
    assert vuln.title == "Original Title"
    assert vuln.summary == "original summary"

    # NVD's description lands as an assertion, not as the entity's summary column.
    summary_assertion = session.scalar(
        select(FieldAssertion).where(
            FieldAssertion.vulnerability_id == vuln.id,
            FieldAssertion.field_name == "summary",
        )
    )
    assert summary_assertion is not None
    assert summary_assertion.value_json["text"] == "Description for CVE-2026-5001"

    types = [e.event_type for e in _events(session)]
    assert types == ["nvd.updated"]  # entity already existed


def test_factory_builds_nvd_pipeline(source):
    pipeline = build_pipeline(source, repo_root="data/repos", nvd_api_key="dummy")
    assert isinstance(pipeline.collector, NvdApiV2Collector)
    assert isinstance(pipeline.fetcher, NvdApiFetcher)


@pytest.mark.asyncio
async def test_api_key_is_sent_as_header_not_in_url(session):
    transport = _FakeTransport([NvdHttpResult(200, _page([], total=0))])
    collector = _collector(transport, api_key="super-secret")
    await collector.collect(None)

    url, headers = transport.calls[0]
    assert headers.get("apiKey") == "super-secret"
    assert "super-secret" not in url
    assert "lastModStartDate" in url and "lastModEndDate" in url
