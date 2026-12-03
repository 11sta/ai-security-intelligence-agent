"""Independent community identity and bounded original source flow; synthetic only."""

import hashlib
from dataclasses import replace
from datetime import UTC, datetime

import pytest

from pipeline.persistence.models import Source
from pipeline.persistence.text_document import TextDocumentParser
from pipeline.sources.errors import TransientCollectorError
from pipeline.sources.http import Capture
from pipeline.sources.legacy.factory import build_pipeline
from pipeline.sources.legacy.text_document import TextDocumentCollector, TextDocumentFetcher
from pipeline.sources.registry import SOURCES
from tests.fixtures.feed_capture import rss

CODE = "langchain_forum"


def response(*, version=1, empty=False):
    content = rss(CODE, version=version, empty=empty)
    return Capture(content, hashlib.sha256(content).hexdigest(), datetime.now(UTC), "application/rss+xml")


@pytest.mark.asyncio
async def test_factory_original_collector_repeat_changed_and_empty():
    definition = SOURCES[CODE]
    assert definition.endpoint.url == "https://forum.langchain.com/latest.rss"
    assert definition.feed_policy.doc_type == "community"
    assert definition.allowed_response_links == frozenset()
    assert SOURCES["hf_community"].endpoint.url != definition.endpoint.url
    source = Source(code=CODE, adapter="registered_document", config={"endpoint": definition.endpoint.url})
    components = build_pipeline(source, repo_root="unused-no-git")
    assert isinstance(components.parser, TextDocumentParser)
    captured = response()
    calls = []

    def transport(endpoint):
        assert endpoint is definition.endpoint
        calls.append(endpoint.url)
        return captured

    collector = TextDocumentCollector(CODE, transport=transport)
    first = await collector.collect(None)
    assert len(first.items) == 1
    raw, kind = await TextDocumentFetcher(collector).fetch(first.items[0])
    assert raw == captured.content and kind == "application/rss+xml"
    replay = await collector.collect(first.candidate_checkpoint.value)
    assert replay.successful_noop and not replay.items
    captured = response(version=2)
    changed = await collector.collect(first.candidate_checkpoint.value)
    assert changed.candidate_checkpoint.value != first.candidate_checkpoint.value
    captured = response(empty=True)
    empty = await collector.collect(changed.candidate_checkpoint.value)
    assert len(empty.items) == 1 and empty.candidate_checkpoint.changed
    assert len(calls) == 4


@pytest.mark.parametrize("fault", ["hash", "incomplete", "status", "type", "link"])
@pytest.mark.asyncio
async def test_invalid_capture_cannot_be_successful_noop(fault):
    original = response()
    changes = {
        "hash": {"sha256": "0" * 64},
        "incomplete": {"complete": False},
        "status": {"status": 503},
        "type": {"content_type": "text/html"},
        "link": {"link": '<https://forum.langchain.com/latest.rss?page=2>; rel="next"'},
    }
    bad = replace(original, **changes[fault])
    with pytest.raises(TransientCollectorError):
        await TextDocumentCollector(CODE, transport=lambda _: bad).collect("sha256:" + original.sha256)
