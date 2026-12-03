"""Configuration-driven source registry.

The registry classifies a feed's role before any adapter is allowed to collect it.
It deliberately distinguishes original evidence from redistributed/derived data.
"""

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, HttpUrl, model_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Source

VerificationStatus = Literal["documentation_verified", "sample_validated", "candidate"]
ImplementationStatus = Literal["planned", "ready"]
EvidenceRole = Literal[
    "identity_primary",
    "package_enrichment",
    "analysis_enrichment",
    "exploitation_enrichment",
    "risk_enrichment",
    "document_discovery",
    "vendor_primary",
]
IncrementalMode = Literal[
    "git_commit",
    "modified_window",
    "asset_query",
    "catalog_etag",
    "daily_snapshot",
    "atom_query",
    "manual",
]


class RateLimitPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    max_requests_per_minute: int = Field(gt=0)
    max_concurrency: int = Field(gt=0, le=20)
    retry_after_respected: bool = True


class SourceDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    code: str = Field(pattern=r"^[a-z0-9_]+$")
    name: str = Field(min_length=1, max_length=255)
    provider: str = Field(min_length=1, max_length=255)
    category: str = Field(min_length=1, max_length=100)
    evidence_role: EvidenceRole
    evidence_independence: Literal["original", "derived", "redistributed"]
    overlaps_with: tuple[str, ...] = ()
    adapter: str = Field(min_length=1, max_length=100)
    # Adapter-specific knobs (bootstrap mode, page size, ...). Kept as an open dict
    # so a new adapter can be configured from YAML without changing this schema;
    # the adapter itself is responsible for validating what it reads.
    adapter_options: dict[str, Any] = Field(default_factory=dict)
    protocol: Literal["git", "https_api", "https_file", "atom"]
    endpoint: HttpUrl
    enabled: bool
    verification_status: VerificationStatus
    implementation_status: ImplementationStatus
    content_types: tuple[str, ...] = Field(min_length=1)
    interval_seconds: int = Field(ge=300)
    priority: int = Field(ge=1, le=100)
    incremental_mode: IncrementalMode
    checkpoint_fields: tuple[str, ...] = Field(min_length=1)
    overlap_seconds: int = Field(ge=0, default=0)
    auth: Literal["none", "optional_api_key", "required_api_key"] = "none"
    rate_limit: RateLimitPolicy
    license_or_terms: str = Field(min_length=1)
    owner: str = Field(min_length=1)
    failure_policy: Literal["retry", "quarantine", "manual_review"]
    notes: str | None = None

    @model_validator(mode="after")
    def validate_evidence_claim(self) -> "SourceDefinition":
        if self.enabled and self.verification_status != "sample_validated":
            raise ValueError("only sample-validated sources may be enabled")
        if self.enabled and self.implementation_status != "ready":
            raise ValueError("only ready adapters may be enabled")
        if self.evidence_independence != "original" and not self.overlaps_with:
            raise ValueError("derived or redistributed sources must declare overlaps_with")
        if self.incremental_mode == "modified_window" and self.overlap_seconds <= 0:
            raise ValueError("modified_window sources require a positive overlap_seconds")
        return self

    def storage_config(self) -> dict:
        return {
            "provider": self.provider,
            "evidence_role": self.evidence_role,
            "evidence_independence": self.evidence_independence,
            "overlaps_with": list(self.overlaps_with),
            "protocol": self.protocol,
            "endpoint": str(self.endpoint),
            "adapter_options": dict(self.adapter_options),
            "verification_status": self.verification_status,
            "implementation_status": self.implementation_status,
            "content_types": list(self.content_types),
            "interval_seconds": self.interval_seconds,
            "incremental_mode": self.incremental_mode,
            "checkpoint_fields": list(self.checkpoint_fields),
            "overlap_seconds": self.overlap_seconds,
            "auth": self.auth,
            "rate_limit": self.rate_limit.model_dump(),
            "license_or_terms": self.license_or_terms,
            "owner": self.owner,
            "failure_policy": self.failure_policy,
            "notes": self.notes,
        }


class SourceRegistry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["1.0"]
    sources: tuple[SourceDefinition, ...]

    @model_validator(mode="after")
    def unique_codes(self) -> "SourceRegistry":
        codes = [source.code for source in self.sources]
        if len(codes) != len(set(codes)):
            raise ValueError("source codes must be unique")
        return self


def load_registry(path: str | Path = "configs/sources.yaml") -> SourceRegistry:
    with Path(path).open(encoding="utf-8") as config_file:
        return SourceRegistry.model_validate(yaml.safe_load(config_file))


def synchronize_sources(session: Session, registry: SourceRegistry) -> None:
    """Idempotently project version-controlled source definitions into PostgreSQL."""

    existing = {
        source.code: source
        for source in session.scalars(
            select(Source).where(Source.code.in_([s.code for s in registry.sources]))
        )
    }
    for definition in registry.sources:
        source = existing.get(definition.code)
        values = {
            "name": definition.name,
            "category": definition.category,
            "adapter": definition.adapter,
            "enabled": definition.enabled,
            "config": definition.storage_config(),
            "priority": definition.priority,
        }
        if source is None:
            session.add(Source(code=definition.code, **values))
        else:
            for field, value in values.items():
                setattr(source, field, value)
