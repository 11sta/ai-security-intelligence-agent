"""Transactional-outbox contract consumed by B and C."""

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

EventType = Literal[
    "vulnerability.created",
    "vulnerability.updated",
    "vulnerability.withdrawn",
    "document.created",
    "document.updated",
    # Enrichment sources use their own namespace so a consumer can tell "the identity
    # of this CVE changed" apart from "an enrichment source learned something new".
    "kev.added",
    "kev.updated",
    "nvd.added",
    "nvd.updated",
    "epss.updated",
    "source.degraded",
    "source.recovered",
    "relevance.assessed",
]


class OutboxEventPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: UUID
    schema_version: Literal["1.0"] = "1.0"
    event_type: EventType
    entity_type: Literal["vulnerability", "document", "source"]
    entity_id: UUID
    entity_version: int = Field(ge=1)
    changed_fields: tuple[str, ...] = ()
    evidence_ids: tuple[UUID, ...] = ()
    payload: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
