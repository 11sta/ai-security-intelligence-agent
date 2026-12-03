"""Complete retained-catalog check receipts, distinct from raw first-seen times."""

from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime
from typing import Literal
from uuid import UUID, uuid4

from pydantic import AwareDatetime, Field, field_validator, model_validator

from pipeline.contracts import FactModel
from pipeline.enrich.cve import parse_kev_catalog


class KevCheckReceipt(FactModel):
    schema_version: Literal[1] = 1
    check_id: UUID
    status: Literal["SUCCESS_COMPLETE_CATALOG_CHECK"] = "SUCCESS_COMPLETE_CATALOG_CHECK"
    started_at: AwareDatetime
    checked_at: AwareDatetime
    raw_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    catalog_version: str = Field(min_length=1, max_length=64)
    catalog_released_at: AwareDatetime
    catalog_count: int = Field(ge=1, le=100_000)
    members: dict[str, bool]
    check_mode: Literal["retained_catalog"] = "retained_catalog"

    @field_validator("members", mode="before")
    @classmethod
    def bounded_members(cls, value: object) -> object:
        if not isinstance(value, dict) or not 1 <= len(value) <= 500:
            raise ValueError("one to 500 check identities required")
        if any(
            not isinstance(k, str) or re.fullmatch(r"CVE-\d{4}-\d{4,}", k) is None or type(v) is not bool
            for k, v in value.items()
        ):
            raise ValueError("invalid identity or nonboolean check member")
        return value

    @model_validator(mode="after")
    def successful_interval(self) -> KevCheckReceipt:
        if self.checked_at < self.started_at or self.checked_at < self.catalog_released_at:
            raise ValueError("check completion precedes start or catalog release")
        if self.checked_at > datetime.now(UTC):
            raise ValueError("future check completion is not evidence")
        return self


def check_retained_catalog(
    content: bytes, *, expected_sha256: str, identities: tuple[str, ...]
) -> KevCheckReceipt:
    """Finish a new complete local check, not a claim of current upstream freshness."""
    started = datetime.now(UTC)
    if hashlib.sha256(content).hexdigest() != expected_sha256:
        raise ValueError("KEV raw differs from approved evidence hash")
    if len(set(identities)) != len(identities):
        raise ValueError("duplicate KEV check identity")
    catalog = parse_kev_catalog(content)
    if catalog.released_at is None:
        raise ValueError("catalog release evidence required for timestamped checks")
    members = set(catalog.members)
    return KevCheckReceipt(
        check_id=uuid4(),
        started_at=started,
        checked_at=datetime.now(UTC),
        raw_sha256=expected_sha256,
        catalog_version=catalog.version,
        catalog_released_at=catalog.released_at,
        catalog_count=len(members),
        members={identity: identity in members for identity in sorted(identities)},
    )
