"""A configurable fake collector for exercising the ingestion state machine
without any network access.

It returns a fixed sequence of items and can be told to raise on a specific item,
which is how the crash-recovery semantics are tested offline.
"""

from datetime import UTC, datetime

from app.collectors.base import BaseCollector, CollectedItem, CollectionBatch, CollectorCheckpoint


class FakeCollector(BaseCollector):
    source_code = "fake"

    def __init__(
        self,
        items: list[CollectedItem],
        *,
        cursor_type: str = "fake_cursor",
    ) -> None:
        self._items = items
        self._cursor_type = cursor_type
        self._next_cursor = len(items)

    @property
    def cursor_type(self) -> str:
        return self._cursor_type

    async def collect(
        self,
        committed_cursor: str | None,
        *,
        etag: str | None = None,
    ) -> CollectionBatch:
        # Cursor is a simple integer index; committed_cursor=None means "from start".
        start = int(committed_cursor) if committed_cursor is not None else 0

        if start >= len(self._items):
            return CollectionBatch(
                items=(),
                candidate_checkpoint=CollectorCheckpoint(
                    cursor_type=self._cursor_type,
                    value=str(self._next_cursor),
                    changed=False,
                ),
                successful_noop=True,
            )

        out = tuple(self._items[start:])
        return CollectionBatch(
            items=out,
            candidate_checkpoint=CollectorCheckpoint(
                cursor_type=self._cursor_type,
                value=str(self._next_cursor),
                changed=True,
            ),
        )


class FakeFetcher:
    """Returns deterministic bytes for every item, optionally failing on one.

    ``fail_on_item`` simulates a per-item failure *during processing* (e.g. a
    parser error or a bad download), which is the crash-recovery scenario that
    matters: earlier items are already persisted, the failing one is not, and
    the committed cursor must not advance past it.
    """

    def __init__(self, fail_on_item: str | None = None) -> None:
        self._fail_on_item = fail_on_item

    async def fetch(self, item: CollectedItem) -> tuple[bytes, str]:
        if self._fail_on_item is not None and item.native_id == self._fail_on_item:
            raise RuntimeError(f"simulated failure on {item.native_id}")
        content = f'{{"id": "{item.native_id}", "op": "{item.operation}"}}'.encode()
        return content, "application/json"


def make_item(native_id: str, operation: str = "added") -> CollectedItem:
    return CollectedItem(
        source_code="fake",
        native_id=native_id,
        operation=operation,  # type: ignore[arg-type]
        source_locator=f"fake://{native_id}",
        published_at=datetime.now(UTC),
        modified_at=datetime.now(UTC),
    )
