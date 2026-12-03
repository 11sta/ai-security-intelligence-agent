"""Synthetic Check Point source wiring; no upstream, real database or approval."""

import hashlib
from dataclasses import replace
from datetime import UTC, datetime
from urllib.parse import parse_qs, urlsplit

import pytest

from pipeline.persistence.models import Source
from pipeline.persistence.text_document import TextDocumentParser
from pipeline.review import capture_source, process_receipt
from pipeline.sources.errors import TransientCollectorError
from pipeline.sources.http import Capture
from pipeline.sources.legacy.factory import build_pipeline
from pipeline.sources.legacy.text_document import TextDocumentCollector, TextDocumentFetcher
from pipeline.sources.registry import SOURCES
from pipeline.storage import EvidenceStore
from tests.fixtures.feed_capture import rss

CODE = "checkpoint_ai_research"
CANONICAL = '<https://research.checkpoint.com/category/ai-research/>; rel="canonical"'


def test_new_registration_does_not_change_arxiv_query_or_old_header_policy():
    assert parse_qs(urlsplit(SOURCES["arxiv_ai_security"].endpoint.url).query) == {
        "search_query": ['ti:"indirect prompt injection" AND cat:cs.CR'],
        "start": ["0"],
        "max_results": ["100"],
        "sortBy": ["lastUpdatedDate"],
        "sortOrder": ["descending"],
    }
    for code, definition in SOURCES.items():
        if code != CODE:
            assert definition.allowed_response_links == frozenset()


def response(content=None, **changes):
    raw = rss(CODE) if content is None else content
    return Capture(
        raw,
        hashlib.sha256(raw).hexdigest(),
        datetime.now(UTC),
        "application/rss+xml",
        link=CANONICAL,
        **changes,
    )


@pytest.mark.asyncio
async def test_factory_collector_fetcher_repeat_update_and_empty():
    source = Source(code=CODE, adapter="registered_document", config={"endpoint": SOURCES[CODE].endpoint.url})
    components = build_pipeline(source, repo_root="unused-no-git")
    assert isinstance(components.parser, TextDocumentParser)
    captured = response()
    calls = []

    def transport(endpoint):
        assert endpoint is SOURCES[CODE].endpoint
        calls.append(endpoint.url)
        return captured

    collector = TextDocumentCollector(CODE, transport=transport)
    first = await collector.collect(None)
    assert len(first.items) == 1
    raw, kind = await TextDocumentFetcher(collector).fetch(first.items[0])
    assert raw == captured.content and kind == "application/rss+xml"
    replay = await collector.collect(first.candidate_checkpoint.value)
    assert replay.successful_noop and not replay.items
    captured = response(rss(CODE, version=2))
    updated = await collector.collect(first.candidate_checkpoint.value)
    assert updated.candidate_checkpoint.value != first.candidate_checkpoint.value
    captured = response(rss(CODE, empty=True))
    empty = await collector.collect(updated.candidate_checkpoint.value)
    assert empty.candidate_checkpoint.changed and len(empty.items) == 1
    assert len(calls) == 4  # Explicit calls only; no item links or hidden retries.


@pytest.mark.parametrize(
    "link",
    [
        '<https://research.checkpoint.com/category/ai-research/feed/?page=2>; rel="next"',
        '<https://evil.invalid/>; rel="canonical"',
        CANONICAL + ', <https://research.checkpoint.com/>; rel="next"',
        CANONICAL + ", " + CANONICAL,
        CANONICAL + "\r\nInjected: bad",
        "unknown",
    ],
)
@pytest.mark.asyncio
async def test_unknown_or_pagination_headers_fail_without_retry(link):
    calls = []

    def transport(_):
        calls.append(1)
        return replace(response(), link=link)

    with pytest.raises(TransientCollectorError):
        await TextDocumentCollector(CODE, transport=transport).collect(None)
    assert calls == [1]
    assert not SOURCES["hf_blog"].accepts_response_link(CANONICAL)


@pytest.mark.parametrize("fault", ["hash", "incomplete", "status", "type"])
@pytest.mark.asyncio
async def test_capture_faults_never_masquerade_as_noop(fault):
    capture = response()
    capture = replace(
        capture,
        **{
            "hash": {"sha256": "0" * 64},
            "incomplete": {"complete": False},
            "status": {"status": 503},
            "type": {"content_type": "text/html"},
        }[fault],
    )
    with pytest.raises(TransientCollectorError):
        await TextDocumentCollector(CODE, transport=lambda _: capture).collect("sha256:" + capture.sha256)


def test_offline_capture_projection_accepts_only_reviewed_header(tmp_path, monkeypatch):
    store = EvidenceStore(tmp_path)
    monkeypatch.setattr("pipeline.review.capture", lambda *a, **k: response())
    _, path, digest = capture_source(store, batch="synthetic-checkpoint", source_id=CODE, live=True)
    result, _ = process_receipt(store, relative=path, receipt_sha256=digest)
    assert result["documents"][0]["doc_type"] == "blog"
    assert result["documents"][0]["body_kind"] == "excerpt"
    assert result["human_approval"] is None and not result["database_written"]
    assert result["committed_cursor"] is None


def test_cross_publisher_body_is_rejected_and_raw_retained(tmp_path, monkeypatch):
    raw = rss(CODE).replace(b"https://research.checkpoint.com/2026/", b"https://evil.invalid/2026/")
    store = EvidenceStore(tmp_path)
    monkeypatch.setattr("pipeline.review.capture", lambda *a, **k: response(raw))
    receipt, path, digest = capture_source(store, batch="synthetic-bad-origin", source_id=CODE, live=True)
    result, _ = process_receipt(store, relative=path, receipt_sha256=digest)
    assert result["status"] == "PAUSED_REVIEW" and not result["database_written"]
    assert store.read_raw(receipt.raw_relative, receipt.raw_sha256) == raw
