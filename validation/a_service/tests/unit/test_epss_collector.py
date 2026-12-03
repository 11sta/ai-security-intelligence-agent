"""Synthetic tests for the registered EPSS collection pipeline."""

from __future__ import annotations

import gzip
import hashlib

import pytest

from pipeline.persistence.epss import EpssSourceParser
from pipeline.persistence.models import Source
from pipeline.sources.errors import ConfigCollectorError, TransientCollectorError
from pipeline.sources.legacy.epss_csv import EpssCsvCollector, EpssCsvFetcher, EpssHttpResult
from pipeline.sources.legacy.factory import (
    EPSS_ENDPOINT,
    EPSS_SOURCE_CODE,
    UnsupportedAdapterError,
    build_pipeline,
)


def source(**config_updates: object) -> Source:
    config: dict[str, object] = {
        "endpoint": EPSS_ENDPOINT,
        "epss_cve_ids": ["CVE-2026-10001", "CVE-2026-10002"],
    }
    config.update(config_updates)
    return Source(
        code=EPSS_SOURCE_CODE,
        name="FIRST EPSS",
        category="risk_enrichment",
        adapter="epss_csv",
        enabled=False,
        config=config,
    )


def snapshot() -> bytes:
    plain = (
        b"#model_version:v2026.06.15,score_date:2026-10-13\n"
        b"cve,epss,percentile\n"
        b"CVE-2026-10001,0.1,0.7\n"
    )
    return gzip.compress(plain, mtime=0)


def test_default_factory_registers_epss_scope_and_parser() -> None:
    built = build_pipeline(source(), repo_root="unused")

    assert isinstance(built.collector, EpssCsvCollector)
    assert isinstance(built.fetcher, EpssCsvFetcher)
    assert isinstance(built.parser, EpssSourceParser)
    assert built.collector.source_code == EPSS_SOURCE_CODE


@pytest.mark.parametrize(
    "updates",
    [
        {"endpoint": "https://attacker.invalid/data.csv.gz"},
        {"epss_cve_ids": []},
        {"epss_cve_ids": ["CVE-2026-10002", "CVE-2026-10001"]},
        {"epss_cve_ids": ["CVE-2026-10001", "CVE-2026-10001"]},
        {"epss_cve_ids": ["not-a-cve"]},
        {"epss_cve_ids": [True]},
        {"epss_cve_ids": "CVE-2026-10001"},
        {"epss_cve_ids": [f"CVE-2026-{n:05d}" for n in range(501)]},
    ],
)
def test_factory_rejects_endpoint_or_invalid_scope(updates: dict[str, object]) -> None:
    with pytest.raises(UnsupportedAdapterError):
        build_pipeline(source(**updates), repo_root="unused")


@pytest.mark.asyncio
async def test_collector_hashes_snapshot_and_skips_identical_content() -> None:
    body = snapshot()
    collector = EpssCsvCollector(
        EPSS_SOURCE_CODE,
        EPSS_ENDPOINT,
        transport=lambda _url: EpssHttpResult(200, body, "Tue, 13 Oct 2026 00:00:00 GMT"),
    )

    first = await collector.collect(None)
    assert len(first.items) == 1
    assert first.candidate_checkpoint.value == "sha256:" + hashlib.sha256(body).hexdigest()
    raw, content_type = await EpssCsvFetcher(collector).fetch(first.items[0])
    assert raw == body
    assert content_type == "application/gzip"

    repeated = await collector.collect(first.candidate_checkpoint.value)
    assert repeated.items == ()
    assert repeated.successful_noop
    assert repeated.candidate_checkpoint.changed is False


@pytest.mark.asyncio
@pytest.mark.parametrize("result", [EpssHttpResult(404, b""), EpssHttpResult(200, b"not gzip")])
async def test_collector_rejects_bad_response(result: EpssHttpResult) -> None:
    collector = EpssCsvCollector(EPSS_SOURCE_CODE, EPSS_ENDPOINT, transport=lambda _url: result)
    with pytest.raises(TransientCollectorError):
        await collector.collect(None)


def test_adapter_does_not_enable_source_during_factory_construction() -> None:
    configured = source()
    build_pipeline(configured, repo_root="unused")
    assert configured.enabled is False


@pytest.mark.parametrize(
    "arguments",
    [
        {"source_code": "unknown"},
        {"endpoint": "http://epss.empiricalsecurity.com/epss_scores-current.csv.gz"},
        {"allowed_hosts": frozenset({"epss.empiricalsecurity.com", "attacker.invalid"})},
    ],
)
def test_collector_cannot_expand_registration(arguments):
    values = {"source_code": EPSS_SOURCE_CODE, "endpoint": EPSS_ENDPOINT, **arguments}
    with pytest.raises(ConfigCollectorError):
        EpssCsvCollector(**values)


async def test_body_budget_and_forged_fetch_item_are_refused(monkeypatch):
    import pipeline.sources.legacy.epss_csv as module

    body = snapshot()
    collector = EpssCsvCollector(
        EPSS_SOURCE_CODE, EPSS_ENDPOINT, transport=lambda _url: EpssHttpResult(200, body)
    )
    batch = await collector.collect(None)
    forged = batch.items[0].model_copy(update={"source_locator": "https://attacker.invalid/"})
    with pytest.raises(TransientCollectorError):
        await EpssCsvFetcher(collector).fetch(forged)
    monkeypatch.setattr(module, "MAX_EPSS_BYTES", len(body) - 1)
    with pytest.raises(ConfigCollectorError):
        await collector.collect(None)
    with pytest.raises(TransientCollectorError):
        await EpssCsvFetcher(collector).fetch(batch.items[0])
