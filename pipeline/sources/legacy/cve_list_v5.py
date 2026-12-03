"""CVE List V5 collector: discover changes in the CVE Program Git repository.

The collector's only job is to translate a ``git_commit`` cursor into a batch of
:class:`CollectedItem` records — one per CVE JSON file that was Added, Modified,
Deleted, or Renamed since the last committed commit. It does not parse CVE content,
write to the database, or decide what the change means; the shared ingestion runner
owns all of that.

Two modes are supported via the source ``config``:

* **bootstrap** (``bootstrap.mode``): ``recent_years`` walks the tree at HEAD and
  emits every ``*.json`` under ``cves/<year>/`` for the most recent N years as
  "added" items. ``full`` walks every year directory. This is what seeds the store
  the first time without importing the entire multi-hundred-thousand-record history.
* **incremental** (the default once a committed cursor exists): a ``git diff``
  between the committed SHA and the fetched HEAD.

The reachability of the committed SHA is checked before any diff: if it is gone,
collection fails loudly (``CheckpointUnreachableError``) rather than silently
jumping to HEAD.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime

from pipeline.sources.collection import (
    BaseCollector,
    CollectedItem,
    CollectionBatch,
    CollectorCheckpoint,
    Operation,
)
from pipeline.sources.errors import ConfigCollectorError
from pipeline.sources.legacy.git_workspace import CheckpointUnreachableError, GitWorkspace

_YEAR_DIR = re.compile(r"^cves/(\d{4})/")
_CVE_FILE = re.compile(r"^CVE-\d{4}-\d{4,}\.json$", re.IGNORECASE)


def _cve_id_from_path(path: str) -> str:
    # e.g. "cves/2026/1xxx/CVE-2026-0001.json" -> "CVE-2026-0001"
    name = path.rsplit("/", 1)[-1]
    return name[:-5] if name.lower().endswith(".json") else name


def _year_of(path: str) -> int | None:
    """Return the 4-digit year directory of a CVE path, or None if it has none."""
    match = _YEAR_DIR.match(path)
    return int(match.group(1)) if match else None


class CVEListV5Collector(BaseCollector):
    source_code = "cve_project"
    cursor_type = "git_commit"

    def __init__(
        self,
        workspace: GitWorkspace,
        *,
        bootstrap_mode: str = "recent_years",
        bootstrap_years: int = 1,
        bootstrap_max_items: int | None = None,
    ) -> None:
        self.workspace = workspace
        self._bootstrap_mode = bootstrap_mode
        self._bootstrap_years = bootstrap_years
        # This is a whole-batch budget, not permission to discard unprocessed
        # paths and commit HEAD. None preserves the original complete scope.
        if bootstrap_max_items is not None and (
            type(bootstrap_max_items) is not int or bootstrap_max_items <= 0
        ):
            raise ValueError("bootstrap_max_items must be a positive integer or None")
        self._bootstrap_max_items = bootstrap_max_items

    @property
    def bootstrap_mode(self) -> str:
        return self._bootstrap_mode

    async def collect(
        self,
        committed_cursor: str | None,
        *,
        etag: str | None = None,
    ) -> CollectionBatch:
        await self.workspace.ensure_cloned()
        await self.workspace.fetch()

        head = await self.workspace.upstream_head_sha()

        if committed_cursor is None:
            items = await self._bootstrap(head)
            return CollectionBatch(
                items=tuple(items),
                candidate_checkpoint=CollectorCheckpoint(
                    cursor_type=self.cursor_type, value=head, changed=bool(items)
                ),
                successful_noop=not items,
            )

        if not await self.workspace.is_reachable(committed_cursor):
            raise CheckpointUnreachableError(
                f"committed cursor {committed_cursor} is no longer reachable upstream; "
                "a baseline rebuild is required"
            )

        items = await self._incremental(committed_cursor, head)
        return CollectionBatch(
            items=tuple(items),
            candidate_checkpoint=CollectorCheckpoint(
                cursor_type=self.cursor_type, value=head, changed=bool(items)
            ),
            successful_noop=not items,
        )

    # -- internal -------------------------------------------------------------

    async def _bootstrap(self, head: str) -> list[CollectedItem]:
        paths = await self.workspace.list_tree(head, "cves/")
        year_paths = [p for p in paths if _YEAR_DIR.match(p) and _CVE_FILE.match(p.rsplit("/", 1)[-1])]
        if self._bootstrap_mode == "full":
            selected = year_paths
        else:
            latest = self._latest_year(year_paths)
            window = {latest - offset for offset in range(self._bootstrap_years)}
            selected = [p for p in year_paths if (year := _year_of(p)) is not None and year in window]

        if self._bootstrap_max_items is not None and len(selected) > self._bootstrap_max_items:
            raise ConfigCollectorError(
                "CVE bootstrap exceeds configured item budget; no checkpoint produced; "
                "complete the declared scope before committing HEAD"
            )

        items: list[CollectedItem] = []
        for path in selected:
            items.append(
                CollectedItem(
                    source_code=self.source_code,
                    native_id=_cve_id_from_path(path),
                    operation="added",
                    source_locator=f"{self.workspace.repo_url}::{path}@{head}",
                    metadata={"path": path, "ref": head, "bootstrap": True},
                )
            )
        return items

    async def _incremental(self, old_sha: str, new_sha: str) -> list[CollectedItem]:
        changes = await self.workspace.changed_paths(old_sha, new_sha)

        items: list[CollectedItem] = []
        for change in changes:
            if not (_YEAR_DIR.match(change.path) and _CVE_FILE.match(change.path.rsplit("/", 1)[-1])):
                continue

            op = change.operation
            if op == "A":
                items.append(self._item("added", change.path, new_sha))
            elif op == "M":
                items.append(self._item("modified", change.path, new_sha))
            elif op == "D":
                items.append(self._item("deleted", change.path, None))
            elif op == "R":
                items.append(
                    self._item(
                        "renamed",
                        change.path,
                        new_sha,
                        metadata={"old_path": change.old_path},
                    )
                )
        return items

    def _item(
        self,
        operation: Operation,
        path: str,
        ref: str | None,
        *,
        metadata: dict[str, object] | None = None,
    ) -> CollectedItem:
        meta: dict[str, object] = {"path": path, "ref": ref} if ref else {"path": path}
        if metadata:
            meta.update(metadata)
        return CollectedItem(
            source_code=self.source_code,
            native_id=_cve_id_from_path(path),
            operation=operation,
            source_locator=f"{self.workspace.repo_url}::{path}@{ref}"
            if ref
            else f"{self.workspace.repo_url}::{path}",
            published_at=None,
            modified_at=None,
            metadata=meta,
        )

    @staticmethod
    def _latest_year(paths: list[str]) -> int:
        years = [year for p in paths if (year := _year_of(p)) is not None]
        return max(years) if years else datetime.now(UTC).year
