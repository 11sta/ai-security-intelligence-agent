"""Fetchers that turn a ``CollectedItem`` from the Git collector into raw bytes.

The Git collector reports file-level changes; the fetcher is what actually reads the
blob bytes (or synthesizes a tombstone for deletions) so the shared ingestion runner
stays source-agnostic.

For a **deleted** item the upstream file no longer exists, so there is nothing to
download. Rather than breaking the "raw evidence lands before parsing" invariant, the
fetcher emits a deterministic tombstone document. The tombstone is the evidence that
the record was removed, and the parser later maps it to a withdrawn event.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

from pipeline.sources.collection import CollectedItem
from pipeline.sources.legacy.git_workspace import GitWorkspace


def _tombstone(native_id: str, path: str) -> bytes:
    payload = {
        "cveId": native_id,
        "state": "DELETED",
        "source_path": path,
        "observed_at": datetime.now(UTC).isoformat(),
    }
    return json.dumps(payload).encode()


class GitBlobFetcher:
    """Reads CVE JSON blobs (and deletion tombstones) from a managed Git workspace."""

    def __init__(self, workspace: GitWorkspace) -> None:
        self.workspace = workspace

    async def fetch(self, item: CollectedItem) -> tuple[bytes, str]:
        ref = item.metadata.get("ref")
        path = item.metadata.get("path") or item.source_locator

        if item.operation == "deleted":
            return _tombstone(item.native_id, path), "application/json"

        if not ref:
            raise ValueError(f"no git ref in metadata for {item.native_id}")

        blob = await self.workspace.read_blob(ref, path)
        return blob, "application/json"


__all__ = ["GitBlobFetcher"]
