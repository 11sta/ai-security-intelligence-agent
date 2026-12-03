"""Assemble a source's collect → fetch → parse pipeline from its registry config.

Both the API and the Celery worker need the same answer to "given this ``Source``
row, which concrete collector / fetcher / parser do I run?", so that mapping lives
here and nowhere else.

An adapter with no registered pipeline raises :class:`UnsupportedAdapterError`
instead of being silently skipped: a source that is ``enabled: true`` but has no
adapter must fail loudly, otherwise it looks healthy while collecting nothing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from pipeline.persistence.advisory import AdvisorySourceParser
from pipeline.persistence.cve5_parser_adapter import CVE5SourceParser
from pipeline.persistence.documents import ArxivSourceParser
from pipeline.persistence.epss import EpssSourceParser
from pipeline.persistence.kev_parser_adapter import KevSourceParser
from pipeline.persistence.models import Source
from pipeline.persistence.nvd_parser_adapter import NvdSourceParser
from pipeline.persistence.nvidia import NvidiaSourceParser
from pipeline.persistence.runner import RawContentFetcher, SourceParser
from pipeline.persistence.text_document import TextDocumentParser
from pipeline.relevance.registry import load_product_registry
from pipeline.relevance.service import RelevanceService
from pipeline.sources.collection import BaseCollector
from pipeline.sources.errors import DataCollectorError
from pipeline.sources.legacy.advisory import AdvisoryCollector, AdvisoryFetcher
from pipeline.sources.legacy.arxiv import ArxivCollector, ArxivFetcher
from pipeline.sources.legacy.cna_api import CNA_CODE, CNA_ENDPOINT, CnaApiCollector, CnaApiFetcher
from pipeline.sources.legacy.cve_list_v5 import CVEListV5Collector
from pipeline.sources.legacy.epss_csv import EpssCsvCollector, EpssCsvFetcher
from pipeline.sources.legacy.git_fetcher import GitBlobFetcher
from pipeline.sources.legacy.git_workspace import GitWorkspace
from pipeline.sources.legacy.kev_catalog import KevCatalogCollector, KevCatalogFetcher
from pipeline.sources.legacy.nvd_api import NvdApiFetcher, NvdApiV2Collector
from pipeline.sources.legacy.nvidia_md import NVIDIA_REPO, NvidiaMdCollector, NvidiaMdFetcher
from pipeline.sources.legacy.text_document import TextDocumentCollector, TextDocumentFetcher
from pipeline.storage import EvidenceStore


class UnsupportedAdapterError(DataCollectorError):
    """No pipeline is registered for the source's adapter."""


EPSS_SOURCE_CODE = "first_epss"
EPSS_ENDPOINT = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"


@dataclass(frozen=True)
class SourcePipeline:
    collector: BaseCollector
    fetcher: RawContentFetcher
    parser: SourceParser | None


def build_pipeline(
    source: Source,
    *,
    repo_root: str,
    nvd_api_key: str | None = None,
    ai_product_registry_path: str = "configs/ai_products.yaml",
    cve_ids: tuple[str, ...] | None = None,
    evidence_store: EvidenceStore | None = None,
) -> SourcePipeline:
    """Return the concrete pipeline for ``source``, or raise if unsupported."""
    config: dict[str, Any] = source.config or {}
    if source.adapter == "nvidia_md":
        if source.code != "nvidia_psirt" or config.get("endpoint") != NVIDIA_REPO:
            raise UnsupportedAdapterError("exact NVIDIA publisher identity required")
        bulletins = config.get("bulletins")
        if not isinstance(bulletins, list):
            raise UnsupportedAdapterError("explicit NVIDIA bulletin scope required")
        nvidia = NvidiaMdCollector(NVIDIA_REPO, repo_root, bulletins=tuple(bulletins), store=evidence_store)
        return SourcePipeline(nvidia, NvidiaMdFetcher(nvidia), NvidiaSourceParser())
    if source.adapter == "cve_api_v5":
        if source.code != CNA_CODE or config.get("endpoint") != CNA_ENDPOINT:
            raise UnsupportedAdapterError("CNA dependency source must retain its fixed publisher identity")
        scope = cve_ids
        if scope is None:
            configured = config.get("cve_ids")
            if not isinstance(configured, list):
                raise UnsupportedAdapterError("explicit CNA dependency scope required")
            scope = tuple(configured)
        cna = CnaApiCollector(scope, store=evidence_store)
        return SourcePipeline(cna, CnaApiFetcher(cna), CVE5SourceParser())
    if source.adapter == "registered_document":
        text_collector = TextDocumentCollector(source.code)
        if config.get("endpoint") != text_collector.definition.endpoint.url:
            raise UnsupportedAdapterError("text endpoint must match fixed registration")
        return SourcePipeline(
            text_collector, TextDocumentFetcher(text_collector), TextDocumentParser(source.code)
        )
    if source.adapter == "repository_advisory":
        collector_advisory = AdvisoryCollector(source.code)
        if config.get("endpoint") != collector_advisory.definition.endpoint.url:
            raise UnsupportedAdapterError("advisory endpoint must match its fixed registration")
        return SourcePipeline(
            collector=collector_advisory,
            fetcher=AdvisoryFetcher(collector_advisory),
            parser=AdvisorySourceParser(source.code),
        )
    if source.adapter == "arxiv_atom":
        endpoint = config.get("endpoint")
        options = config.get("adapter_options") or {}
        if not endpoint:
            raise UnsupportedAdapterError(f"source {source.code!r} has no endpoint")
        collector = ArxivCollector(
            str(endpoint),
            query=str(options.get("query") or ""),
            max_results=int(options.get("max_results", 100)),
            source_code=source.code,
        )
        return SourcePipeline(
            collector=collector, fetcher=ArxivFetcher(collector), parser=ArxivSourceParser()
        )
    if source.adapter == "cve_git":
        relevance = RelevanceService(load_product_registry(ai_product_registry_path))
        return _cve_git_pipeline(source, config, repo_root, relevance)

    if source.adapter == "cisa_kev_json":
        return _kev_pipeline(source, config)

    if source.adapter == "epss_csv":
        if cve_ids is not None and list(cve_ids) != config.get("epss_cve_ids"):
            raise UnsupportedAdapterError("EPSS explicit supplement scope must equal registered scope")
        return _epss_pipeline(source, config)

    if source.adapter == "nvd_api_v2":
        if cve_ids is not None:
            from pipeline.sources.legacy.nvd_dependency import NVD_ENDPOINT, NvdDependencyCollector

            if source.code != "nvd" or config.get("endpoint") != NVD_ENDPOINT or evidence_store is None:
                raise UnsupportedAdapterError(
                    "exact registered NVD dependency source and evidence store required"
                )
            dependency = NvdDependencyCollector(cve_ids, store=evidence_store)
            return SourcePipeline(dependency, NvdApiFetcher(dependency), NvdSourceParser())
        relevance = RelevanceService(load_product_registry(ai_product_registry_path))
        return _nvd_pipeline(source, config, nvd_api_key, relevance)

    raise UnsupportedAdapterError(
        f"no pipeline registered for adapter {source.adapter!r} (source {source.code!r})"
    )


def _epss_pipeline(source: Source, config: dict[str, Any]) -> SourcePipeline:
    endpoint = config.get("endpoint")
    if source.code != EPSS_SOURCE_CODE or endpoint != EPSS_ENDPOINT:
        raise UnsupportedAdapterError("EPSS source must match its fixed registration")
    raw_ids = config.get("epss_cve_ids")
    if (
        not isinstance(raw_ids, list)
        or not 1 <= len(raw_ids) <= 500
        or any(not isinstance(identity, str) for identity in raw_ids)
        or raw_ids != sorted(set(raw_ids))
        or any(re.fullmatch(r"CVE-\d{4}-\d{4,}", identity) is None for identity in raw_ids)
    ):
        raise UnsupportedAdapterError("EPSS source requires a sorted unique scope of 1..500 CVEs")
    collector = EpssCsvCollector(source.code, EPSS_ENDPOINT)
    return SourcePipeline(
        collector=collector,
        fetcher=EpssCsvFetcher(collector),
        parser=EpssSourceParser(frozenset(raw_ids)),
    )


def _nvd_pipeline(
    source: Source,
    config: dict[str, Any],
    api_key: str | None,
    relevance: RelevanceService,
) -> SourcePipeline:
    endpoint = config.get("endpoint")
    if not endpoint:
        raise UnsupportedAdapterError(f"source {source.code!r} has no endpoint in its stored config")
    options: dict[str, Any] = config.get("adapter_options") or {}
    # Pacing is driven by the source's configured rate limit (sources.yaml is the
    # single source of truth), not hard-coded, so raising it after adding an API key
    # is a config change rather than a code change.
    rate = config.get("rate_limit") or {}
    rpm = int(rate.get("max_requests_per_minute") or 5)
    collector = NvdApiV2Collector(
        str(endpoint),
        api_key=api_key or None,
        results_per_page=int(options.get("results_per_page", 2000)),
        overlap_seconds=int(config.get("overlap_seconds", 600)),
        bootstrap_hours=int(options.get("bootstrap_hours", 24)),
        max_pages=int(options.get("max_pages", 20)),
        min_interval_seconds=60.0 / rpm,
    )
    return SourcePipeline(
        collector=collector,
        fetcher=NvdApiFetcher(collector),
        parser=NvdSourceParser(relevance),
    )


def _kev_pipeline(source: Source, config: dict[str, Any]) -> SourcePipeline:
    endpoint = config.get("endpoint")
    if not endpoint:
        raise UnsupportedAdapterError(f"source {source.code!r} has no endpoint in its stored config")
    collector = KevCatalogCollector(str(endpoint))
    return SourcePipeline(
        collector=collector,
        fetcher=KevCatalogFetcher(collector),
        parser=KevSourceParser(),
    )


def _cve_git_pipeline(
    source: Source,
    config: dict[str, Any],
    repo_root: str,
    relevance: RelevanceService,
) -> SourcePipeline:
    endpoint = config.get("endpoint")
    if not endpoint:
        raise UnsupportedAdapterError(f"source {source.code!r} has no endpoint in its stored config")

    options: dict[str, Any] = config.get("adapter_options") or {}
    # The working directory is keyed by source code so two sources never share a clone.
    workspace = GitWorkspace(str(endpoint), repo_root, name=source.code)
    collector = CVEListV5Collector(
        workspace,
        bootstrap_mode=str(options.get("bootstrap_mode", "recent_years")),
        bootstrap_years=int(options.get("bootstrap_years", 1)),
        bootstrap_max_items=options.get("bootstrap_max_items"),
    )
    return SourcePipeline(
        collector=collector,
        fetcher=GitBlobFetcher(workspace),
        parser=CVE5SourceParser(relevance),
    )


__all__ = ["SourcePipeline", "UnsupportedAdapterError", "build_pipeline"]
