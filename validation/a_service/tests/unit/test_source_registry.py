from pathlib import Path

import pytest
from pydantic import ValidationError

from app.source_registry import SourceDefinition, load_registry

ROOT = Path(__file__).resolve().parents[2]


def test_source_catalog_loads_and_only_ready_sample_validated_sources_are_enabled() -> None:
    registry = load_registry(ROOT / "configs" / "sources.yaml")

    assert len(registry.sources) >= 7
    assert all(
        source.verification_status == "sample_validated"
        for source in registry.sources
        if source.enabled
    )
    assert all(
        source.implementation_status == "ready" for source in registry.sources if source.enabled
    )
    assert any(source.evidence_independence == "redistributed" for source in registry.sources)


def test_candidate_source_cannot_be_enabled() -> None:
    definition = {
        "code": "candidate",
        "name": "Candidate",
        "provider": "Example",
        "category": "example",
        "evidence_role": "document_discovery",
        "evidence_independence": "original",
        "adapter": "example",
        "protocol": "https_api",
        "endpoint": "https://example.invalid/feed",
        "enabled": True,
        "verification_status": "candidate",
        "implementation_status": "planned",
        "content_types": ["document"],
        "interval_seconds": 3600,
        "priority": 1,
        "incremental_mode": "manual",
        "checkpoint_fields": ["manual_review_date"],
        "rate_limit": {"max_requests_per_minute": 1, "max_concurrency": 1},
        "license_or_terms": "Verify first",
        "owner": "A",
        "failure_policy": "manual_review",
    }
    with pytest.raises(ValidationError, match="only sample-validated"):
        SourceDefinition.model_validate(definition)


def test_documentation_only_source_cannot_be_enabled() -> None:
    registry = load_registry(ROOT / "configs" / "sources.yaml")
    source = registry.sources[0].model_copy(
        update={"enabled": True, "verification_status": "documentation_verified"}
    )
    with pytest.raises(ValidationError, match="only sample-validated"):
        SourceDefinition.model_validate(source.model_dump())
