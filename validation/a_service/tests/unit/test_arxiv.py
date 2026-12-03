import hashlib

import pytest

from app.collectors.arxiv import ArxivCollector, ArxivFetcher
from app.collectors.errors import ConfigCollectorError
from app.collectors.factory import build_pipeline
from app.models import Source
from app.parsers.arxiv import ArxivFeedError, parse_arxiv_feed
from tests.fixtures.arxiv_fixture import atom_feed

ENDPOINT = "https://export.arxiv.org/api/query"


def test_atom_is_abstract_with_version_and_no_invented_cve():
    doc = parse_arxiv_feed(atom_feed())[0]
    assert doc.native_id == "2601.12345" and doc.body_kind == "abstract"
    assert str(doc.canonical_url) == "https://arxiv.org/abs/2601.12345v1"
    assert doc.metadata["authors"] == ["Fixture Author"]
    assert doc.metadata["relevance"]["decision"] == "review"
    assert doc.metadata["relevance"]["candidate_decision"] == "include"
    assert "cve_ids" not in doc.metadata
    assert doc.body_text == doc.summary


@pytest.mark.parametrize(
    "payload",
    [
        atom_feed(total=2),
        atom_feed(start=1),
        atom_feed(modified="2026-01-01"),
        atom_feed(abstract=""),
        atom_feed().replace(b"arxiv.org/abs", b"evil.invalid/abs"),
        b"<html>upstream changed</html>",
        b'<!DOCTYPE feed [<!ENTITY x SYSTEM "file:///secret">]><feed>&x;</feed>',
    ],
)
def test_bad_or_incomplete_feed_blocks_processing(payload):
    with pytest.raises(ArxivFeedError):
        parse_arxiv_feed(payload)


def test_empty_complete_feed_and_unknown_are_not_fabricated():
    assert parse_arxiv_feed(atom_feed(total=0)) == ()
    doc = parse_arxiv_feed(atom_feed(abstract="A result needing assessment", title="Paper"))[0]
    assert doc.metadata["relevance"]["decision"] == "review"
    assert doc.metadata["relevance"]["risk_category"] == "unknown"


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://export.arxiv.org/api/query",
        "https://user:secret@export.arxiv.org/api/query",
        "https://export.arxiv.org/api/query?x=1",
    ],
)
def test_adapter_rejects_unsafe_endpoint(endpoint):
    with pytest.raises(ConfigCollectorError):
        ArxivCollector(endpoint, query="test")


async def test_collect_once_fetch_cached_and_committed_digest_noop():
    calls = []
    content = atom_feed()
    collector = ArxivCollector(
        ENDPOINT, query='ti:"prompt injection"', transport=lambda url: calls.append(url) or content
    )
    batch = await collector.collect(None)
    fetched, media = await ArxivFetcher(collector).fetch(batch.items[0])
    assert len(calls) == 1 and fetched == content and media == "application/atom+xml"
    assert "sortBy=lastUpdatedDate" in calls[0] and "start=0" in calls[0]
    digest = "sha256:" + hashlib.sha256(content).hexdigest()
    assert batch.candidate_checkpoint.value == digest
    assert (await collector.collect(digest)).successful_noop
    assert len(calls) == 2  # one request per explicit invocation, no hidden fetch/retry
    with pytest.raises(ConfigCollectorError):
        await ArxivFetcher(collector).fetch(
            batch.items[0].model_copy(update={"source_locator": "file:///x"})
        )


def test_factory_registers_atom_with_a_real_parser():
    source = Source(
        code="arxiv_ai_security",
        adapter="arxiv_atom",
        config={"endpoint": ENDPOINT, "adapter_options": {"query": "test", "max_results": 10}},
    )
    pipeline = build_pipeline(source, repo_root="unused")
    assert isinstance(pipeline.collector, ArxivCollector) and pipeline.parser is not None
