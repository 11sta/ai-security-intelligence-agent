"""Explicit complete NVIDIA scope; Git versions and pinned raw evidence.

No whole-catalog discovery claim. Scope changes require controlled re-admission.
All selected bodies and official sidecars must succeed before a candidate cursor.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Callable
from pathlib import Path
from uuid import uuid4

from pipeline.sources.collection import BaseCollector, CollectedItem, CollectionBatch, CollectorCheckpoint
from pipeline.sources.errors import ConfigCollectorError, TransientCollectorError
from pipeline.sources.http import Capture, Endpoint, capture
from pipeline.sources.legacy.git_workspace import (
    _DEFAULT_COMMAND_TIMEOUT,
    CheckpointUnreachableError,
    GitWorkspace,
)
from pipeline.storage import EvidenceStore

NVIDIA_REPO = "https://github.com/NVIDIA/product-security.git"
NVIDIA_RAW = "https://raw.githubusercontent.com/NVIDIA/product-security/"
_SCOPE = re.compile(r"20[0-9]{2}/[0-9]{4}")


class NvidiaGitWorkspace(GitWorkspace):
    async def ensure_cloned(self) -> None:
        await super().ensure_cloned()
        _, origin = await self._run_in_workdir("remote", "get-url", "origin")
        if origin.strip() != NVIDIA_REPO:
            raise ConfigCollectorError("NVIDIA cache origin differs from admitted publisher")

    async def _run(
        self, *args: str, check: bool = True, timeout: int = _DEFAULT_COMMAND_TIMEOUT
    ) -> tuple[int, str]:
        return await super()._run(
            "-c",
            "http.followRedirects=false",
            "-c",
            "protocol.file.allow=never",
            *args,
            check=check,
            timeout=timeout,
        )


class NvidiaMdCollector(BaseCollector):
    source_code = "nvidia_psirt"
    cursor_type = "nvidia_scoped_commit_v1"

    def __init__(
        self,
        repo_url: str,
        repo_root: str,
        *,
        bulletins: tuple[str, ...],
        name: str = "nvidia_psirt",
        transport: Callable[[Endpoint], Capture] | None = None,
        store: EvidenceStore | None = None,
    ) -> None:
        if repo_url != NVIDIA_REPO:
            raise ConfigCollectorError("exact official NVIDIA repository required")
        if (
            not isinstance(bulletins, tuple)
            or not 1 <= len(bulletins) <= 10
            or any(not isinstance(value, str) or _SCOPE.fullmatch(value) is None for value in bulletins)
            or bulletins != tuple(sorted(set(bulletins)))
        ):
            raise ConfigCollectorError("explicit sorted unique NVIDIA bulletin scope required")
        self.workspace = NvidiaGitWorkspace(repo_url, repo_root, name=name)
        self.bulletins = bulletins
        self.scope_sha256 = hashlib.sha256(json.dumps(bulletins).encode()).hexdigest()
        self.transport = transport or (lambda endpoint: capture(endpoint, live=True))
        self.store = store or EvidenceStore(Path.cwd())
        self.responses: dict[str, Capture] = {}
        self.locators: dict[str, str] = {}

    def _capture(self, url: str, *, sidecar: bool) -> Capture:
        endpoint = Endpoint(url, frozenset({"raw.githubusercontent.com"}), 256 if sidecar else 2_000_000)
        prefix = "nvidia-captures/" + uuid4().hex
        self.store.write_json(prefix + ".attempt.json", {"source_id": self.source_code, "url": url})
        response = self.transport(endpoint)
        relative, digest = self.store.put_raw(response.content)
        self.store.write_json(
            prefix + ".receipt.json",
            {
                "source_id": self.source_code,
                "url": url,
                "raw_relative": relative,
                "raw_sha256": digest,
                "status": response.status,
                "complete": response.complete,
                "error_type": response.error_type,
                "received_at": response.received_at.isoformat(),
                "content_type": response.content_type,
            },
        )
        if (
            response.status != 200
            or not response.complete
            or response.error_type is not None
            or response.link
            or response.content_type not in {"text/plain", "text/markdown", "application/octet-stream"}
            or response.charset.lower() not in {"utf-8", "us-ascii"}
            or not response.content
            or len(response.content) > endpoint.max_bytes
            or digest != response.sha256
        ):
            raise TransientCollectorError("NVIDIA response rejected; retain evidence and pause")
        return response

    async def collect(self, committed_cursor: str | None, *, etag: str | None = None) -> CollectionBatch:
        self.responses = {}
        self.locators = {}
        old = None
        if committed_cursor:
            try:
                previous = json.loads(committed_cursor)
                old = previous["commit"]
                if (
                    previous["scope_sha256"] != self.scope_sha256
                    or not isinstance(old, str)
                    or re.fullmatch(r"[0-9a-f]{40}", old) is None
                ):
                    raise ValueError("scope/version differs")
            except (ValueError, TypeError, KeyError) as exc:
                raise ConfigCollectorError(
                    "NVIDIA cursor scope differs; controlled re-admission required"
                ) from exc
        await self.workspace.ensure_cloned()
        await self.workspace.fetch(depth=100)
        if old and not await self.workspace.is_reachable(old):
            raise CheckpointUnreachableError("committed NVIDIA cursor is unavailable")
        commit = await self.workspace.upstream_head_sha()
        if re.fullmatch(r"[0-9a-f]{40}", commit) is None:
            raise TransientCollectorError("invalid NVIDIA upstream commit")
        value = json.dumps({"commit": commit, "scope_sha256": self.scope_sha256}, sort_keys=True)
        if old == commit:
            return CollectionBatch(
                items=(),
                candidate_checkpoint=CollectorCheckpoint(
                    cursor_type=self.cursor_type, value=value, changed=False
                ),
                successful_noop=True,
            )
        paths = set(await self.workspace.list_tree(commit))
        items = []
        started = time.monotonic()
        total = 0
        for bulletin in self.bulletins:
            path = f"{bulletin}/{bulletin.split('/')[1]}.md"
            if path not in paths or path + ".sha256" not in paths or time.monotonic() - started > 120:
                raise TransientCollectorError("selected NVIDIA bulletin/sidecar missing or budget exhausted")
            url = NVIDIA_RAW + commit + "/" + path
            body = self._capture(url, sidecar=False)
            sidecar = self._capture(url + ".sha256", sidecar=True)
            expected = sidecar.content.decode("ascii").strip()
            total += len(body.content)
            if (
                re.fullmatch(r"[0-9a-f]{64}", expected) is None
                or body.sha256 != expected
                or total > 6_000_000
                or time.monotonic() - started > 120
            ):
                raise TransientCollectorError("NVIDIA checksum or complete scope budget rejected")
            native_id = "nvidia-" + bulletin.replace("/", "-")
            self.responses[native_id] = body
            self.locators[native_id] = url
            items.append(
                CollectedItem(
                    source_code=self.source_code,
                    native_id=native_id,
                    operation="snapshot",
                    source_locator=url,
                    metadata={"upstream_commit": commit, "official_sha256": expected},
                )
            )
        return CollectionBatch(
            items=tuple(items),
            candidate_checkpoint=CollectorCheckpoint(cursor_type=self.cursor_type, value=value, changed=True),
            successful_noop=False,
        )


class NvidiaMdFetcher:
    def __init__(self, collector: NvidiaMdCollector) -> None:
        self.collector = collector

    async def fetch(self, item: CollectedItem) -> tuple[bytes, str]:
        response = self.collector.responses.get(item.native_id)
        if (
            response is None
            or item.source_code != self.collector.source_code
            or item.source_locator != self.collector.locators.get(item.native_id)
            or item.metadata.get("official_sha256") != response.sha256
            or hashlib.sha256(response.content).hexdigest() != response.sha256
        ):
            raise TransientCollectorError("NVIDIA body missing or differs from discovered evidence")
        return response.content, "text/markdown"
