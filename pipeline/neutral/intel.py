"""Versioned internal contracts shared by all collectors and parsers."""

from datetime import datetime
from typing import Any, Final, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, HttpUrl, field_validator

# Pinned so the Literal-typed ``contract_version`` fields below type-check against a
# single constant. ``Final`` makes the checker infer the literal type, so the version
# cannot silently drift from the fields that pin it.
CONTRACT_VERSION: Final = "1.0"


class ContractModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class IdentifierInput(ContractModel):
    identifier_type: Literal["CVE", "GHSA", "OSV", "VENDOR", "CERT", "OTHER"]
    identifier_value: str = Field(min_length=1, max_length=255)
    relation_type: Literal["primary", "alias", "related"] = "primary"
    confidence: float = Field(default=1.0, ge=0, le=1)


class Reference(ContractModel):
    url: HttpUrl
    label: str | None = Field(default=None, max_length=500)
    source_pointer: str | None = Field(
        default=None,
        description="JSON Pointer, XPath, or line range in the retained raw evidence.",
    )


class AffectedProduct(ContractModel):
    vendor: str | None = Field(default=None, max_length=255)
    product: str | None = Field(default=None, max_length=255)
    ecosystem: str | None = Field(default=None, max_length=100)
    package_name: str | None = Field(default=None, max_length=255)
    purl: str | None = Field(default=None, max_length=1000)
    cpe: str | None = Field(default=None, max_length=1000)
    version_scheme: str | None = Field(default=None, max_length=100)
    version_start: str | None = Field(default=None, max_length=255)
    version_start_type: Literal["included", "excluded"] | None = None
    version_end: str | None = Field(default=None, max_length=255)
    version_end_type: Literal["included", "excluded"] | None = None
    fixed_version: str | None = Field(default=None, max_length=255)
    status: Literal["affected", "unaffected", "unknown"] = "affected"

    @field_validator("purl")
    @classmethod
    def purl_must_be_a_package_url(cls, value: str | None) -> str | None:
        if value is not None and not value.startswith("pkg:"):
            raise ValueError("purl must start with 'pkg:'")
        return value


class Metric(ContractModel):
    metric_type: Literal["CVSS", "EPSS", "KEV", "SSVC", "OTHER"]
    metric_version: str | None = Field(default=None, max_length=50)
    score: float | None = Field(default=None, ge=0)
    percentile: float | None = Field(default=None, ge=0, le=1)
    vector: str | None = Field(default=None, max_length=1000)
    effective_date: datetime | None = None
    source: str = Field(min_length=1, max_length=100)


class RawIntelItem(ContractModel):
    """Immutable raw observation, kept before any parser or LLM sees it."""

    contract_version: Literal["1.0"] = CONTRACT_VERSION
    source: str = Field(min_length=1, max_length=100)
    native_id: str = Field(min_length=1, max_length=255)
    url: HttpUrl | None = None
    published_at: datetime | None = None
    modified_at: datetime | None = None
    fetched_at: datetime
    content_type: str = Field(min_length=1, max_length=255)
    payload: bytes = Field(min_length=1)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ParsedIntelItem(ContractModel):
    """Source-neutral parser output; no current-view decisions belong here."""

    contract_version: Literal["1.0"] = CONTRACT_VERSION
    identifiers: tuple[IdentifierInput, ...] = Field(min_length=1)
    title: str | None = Field(default=None, max_length=500)
    summary: str | None = None
    products: tuple[AffectedProduct, ...] = ()
    cwes: tuple[str, ...] = ()
    metrics: tuple[Metric, ...] = ()
    references: tuple[Reference, ...] = ()
    published_at: datetime | None = None
    modified_at: datetime | None = None
    source_record_id: UUID
    # Source-specific extras the parser wants to preserve but the neutral contract
    # does not yet model (e.g. CVE v5 ADP/CNA containers, dataVersion, state).
    metadata: dict[str, Any] = Field(default_factory=dict)
