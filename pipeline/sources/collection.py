"""Collector contract: a collector reports upstream changes, nothing more.

A collector's job is deliberately thin: given the last reliably-committed cursor,
produce the set of source-side changes that happened since then. It does NOT parse,
persist, enrich, resolve, or write to the database. Parsing and persistence belong
to the ingestion runner, which stays identical across Git / API / RSS / ETag sources.

Two distinct objects are intentionally kept apart:

* ``CollectedItem`` — *what changed upstream* (added/modified/deleted/renamed).
* ``RawIntelItem``  — *what raw content we actually downloaded*, produced downstream.

This separation is what lets one state machine serve every incremental strategy.
"""

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Operation = Literal["added", "modified", "deleted", "renamed", "snapshot"]


class CollectedItem(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    source_code: str = Field(min_length=1, max_length=100)
    native_id: str = Field(min_length=1, max_length=255)
    operation: Operation
    # Locator of the raw content for this change (a file path, URL, or key).
    source_locator: str = Field(min_length=1)
    published_at: datetime | None = None
    modified_at: datetime | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class CollectorCheckpoint(BaseModel):
    """The upstream position a collector has observed and can resume from.

    ``value`` is the candidate *observed* cursor; it must not be committed by the
    runner until every item up to it has been reliably persisted.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    cursor_type: str = Field(min_length=1, max_length=50)
    value: str = Field(min_length=1)
    window_start: datetime | None = None
    window_end: datetime | None = None
    etag: str | None = Field(default=None, max_length=512)
    last_modified: str | None = Field(default=None, max_length=512)
    changed: bool = False


class CollectionBatch(BaseModel):
    """Result of one collector invocation: the changes plus a candidate cursor."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    items: tuple[CollectedItem, ...] = ()
    candidate_checkpoint: CollectorCheckpoint
    # True when the upstream was checked successfully but nothing changed (a no-op).
    successful_noop: bool = False


class BaseCollector(ABC):
    """Discover upstream changes relative to a committed cursor.

    Subclasses implement :meth:`collect` and declare their ``source_code``.
    They must remain free of database, parser, and enrichment logic.
    """

    source_code: str

    @abstractmethod
    async def collect(
        self,
        committed_cursor: str | None,
        *,
        etag: str | None = None,
    ) -> CollectionBatch:
        """Return changes since ``committed_cursor`` (or the initial baseline if None).

        ``etag`` carries the previously-observed upstream ETag for conditional
        request sources (KEV's ``catalog_etag`` cursor). Git-based collectors ignore
        it; only single-file snapshot sources use it to issue ``If-None-Match``.
        """

    @property
    def cursor_type(self) -> str:
        raise NotImplementedError
