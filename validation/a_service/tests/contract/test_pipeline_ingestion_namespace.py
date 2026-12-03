"""MIG-3 keeps one implementation behind the old and new import paths."""

import importlib
import inspect

import pytest
from sqlalchemy.orm import Session


@pytest.mark.parametrize(
    "legacy,current",
    [
        ("app.ingestion.upsert", "pipeline.persistence.upsert"),
        ("app.ingestion.nvd_upsert", "pipeline.persistence.nvd_upsert"),
        ("app.ingestion.kev_upsert", "pipeline.persistence.kev_upsert"),
        ("app.ingestion.documents", "pipeline.persistence.documents"),
        ("app.ingestion.cve5_parser_adapter", "pipeline.persistence.cve5_parser_adapter"),
        ("app.ingestion.nvd_parser_adapter", "pipeline.persistence.nvd_parser_adapter"),
        ("app.ingestion.kev_parser_adapter", "pipeline.persistence.kev_parser_adapter"),
        ("app.relevance.registry", "pipeline.relevance.registry"),
        ("app.relevance.rules", "pipeline.relevance.rules"),
        ("app.relevance.service", "pipeline.relevance.service"),
        ("app.collectors.net", "pipeline.sources.legacy.net"),
        ("app.collectors.git_workspace", "pipeline.sources.legacy.git_workspace"),
        ("app.collectors.git_fetcher", "pipeline.sources.legacy.git_fetcher"),
        ("app.collectors.cve_list_v5", "pipeline.sources.legacy.cve_list_v5"),
        ("app.collectors.nvd_api", "pipeline.sources.legacy.nvd_api"),
        ("app.collectors.kev_catalog", "pipeline.sources.legacy.kev_catalog"),
        ("app.collectors.arxiv", "pipeline.sources.legacy.arxiv"),
        ("app.collectors.factory", "pipeline.sources.legacy.factory"),
    ],
)
def test_legacy_module_is_the_pipeline_implementation(legacy: str, current: str) -> None:
    assert importlib.import_module(legacy) is importlib.import_module(current)


@pytest.mark.parametrize(
    "callable_path",
    [
        "pipeline.persistence.upsert.upsert_cve",
        "pipeline.persistence.nvd_upsert.upsert_nvd_item",
        "pipeline.persistence.kev_upsert.upsert_kev_entry",
        "pipeline.persistence.documents.upsert_document",
        "pipeline.relevance.service.RelevanceService.assess_and_persist",
        "pipeline.persistence.cve5_parser_adapter.CVE5SourceParser.parse_and_upsert",
        "pipeline.persistence.nvd_parser_adapter.NvdSourceParser.parse_and_upsert",
        "pipeline.persistence.kev_parser_adapter.KevSourceParser.parse_and_upsert",
        "pipeline.persistence.documents.ArxivSourceParser.parse_and_upsert",
    ],
)
def test_persistence_entrypoints_require_an_explicit_session(callable_path: str) -> None:
    module_name, _, attribute_path = callable_path.rpartition(".")
    try:
        target = getattr(importlib.import_module(module_name), attribute_path)
    except ModuleNotFoundError:
        class_path, _, method_name = callable_path.rpartition(".")
        owner_module, _, class_name = class_path.rpartition(".")
        target = getattr(getattr(importlib.import_module(owner_module), class_name), method_name)
    parameter = inspect.signature(target).parameters["session"]
    assert parameter.default is inspect.Parameter.empty
    assert parameter.annotation in {"Session", Session}


def test_a_models_base_and_exceptions_are_shared() -> None:
    from app.collectors.errors import DataCollectorError as LegacyError
    from app.db import Base as LegacyBase
    from app.models import SourceRecord as LegacySourceRecord
    from pipeline.persistence.base import Base
    from pipeline.persistence.models import SourceRecord
    from pipeline.sources.errors import DataCollectorError

    assert LegacyBase is Base
    assert LegacySourceRecord is SourceRecord
    assert LegacyError is DataCollectorError
