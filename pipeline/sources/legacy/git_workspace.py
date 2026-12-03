"""Git working-directory lifecycle for the CVE List V5 collector.

Owns the ``git`` subprocess boundary: clone on first use, fetch on subsequent runs,
and a per-repo lock so two collection jobs never mutate the same working tree at
once. It also validates that a previously-committed cursor SHA is still reachable;
if it is not, collection fails loudly instead of silently jumping to HEAD (which
would drop or duplicate records).

No parsing happens here — this layer only reports which file paths changed between
two commits and how to read a blob at a given path.
"""

from __future__ import annotations

import asyncio
import logging
import os
import shutil
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path

from pipeline.sources.errors import DataCollectorError

logger = logging.getLogger(__name__)

# A default-branch clone of cvelistV5 transfers every commit and tree object even
# under --filter=blob:none, so the per-command default of 120s cannot cover it.
# Short queries (rev-parse, diff, cat-file) keep the default.
_DEFAULT_COMMAND_TIMEOUT = 120
_CLONE_TIMEOUT_SECONDS = 3_600


@dataclass(frozen=True)
class GitChange:
    """One file-level change between two commits, mapped to a CollectedItem operation."""

    path: str
    old_path: str | None  # set only for renames
    operation: str  # "A" | "M" | "D" | "R"


class CheckpointUnreachableError(DataCollectorError):
    """The committed cursor SHA is no longer present in the upstream repository."""


class GitWorkspace:
    """A bare-ish managed clone of a single upstream Git repository.

    Uses a normal (non-bare) clone so ``git diff`` and ``git show`` behave
    conventionally. All subprocess calls run through :func:`asyncio.to_thread` so
    the async collector does not block the event loop.
    """

    def __init__(self, repo_url: str, root: str | Path, *, name: str = "repo") -> None:
        self.repo_url = repo_url
        self.root = Path(root)
        self.workdir = self.root / name
        # Per-repo lock: one lock object per (root, name) shared by every
        # GitWorkspace instance pointing at the same directory, so concurrent jobs
        # serialize instead of corrupting each other's index/refs.
        self._lock = _locks.setdefault(self.workdir, threading.Lock())

    # -- lifecycle -----------------------------------------------------------

    async def ensure_cloned(self) -> None:
        """Clone once; repair a working directory left half-created by a failed clone.

        Presence of ``.git`` is NOT proof of a usable clone. An interrupted clone
        (timeout, SIGTERM, network drop) leaves the directory behind, and treating
        that as "already cloned" would skip every future attempt and fail
        permanently at the first ``rev-parse``. Completeness is therefore decided by
        git itself: a usable clone resolves ``HEAD``.

        ``origin/HEAD`` is deliberately NOT part of the check — some git versions do
        not create it for local clones, which would discard perfectly good clones.
        """
        if (self.workdir / ".git").is_dir():
            code, _ = await self._run_in_workdir("rev-parse", "--verify", "HEAD", check=False)
            if code == 0:
                return
            # Quarantine rather than delete: an interrupted clone carries no usable
            # object, but keeping it preserves the evidence of what failed. The
            # target is made unique because shutil.move would otherwise move *into*
            # an already existing directory instead of replacing it.
            broken = self._quarantine_path()
            logger.warning("discarding incomplete clone at %s -> %s", self.workdir, broken)
            await asyncio.to_thread(shutil.move, str(self.workdir), str(broken))
        await self._run(
            "clone",
            "--filter=blob:none",
            "--no-checkout",
            self.repo_url,
            str(self.workdir),
            timeout=_CLONE_TIMEOUT_SECONDS,
        )

    async def fetch(self, *, depth: int | None = None) -> None:
        """Fetch upstream refs into the working directory."""
        args = ["fetch", "--prune", "origin"]
        if depth is not None:
            args += [f"--depth={depth}"]
        await self._run_in_workdir(*args)

    async def checkout(self, ref: str) -> None:
        await self._run_in_workdir("checkout", "--force", ref)

    # -- cursor / reachability ----------------------------------------------

    async def is_reachable(self, sha: str) -> bool:
        """Return True if ``sha`` is an object present in the local object store."""
        code, _ = await self._run_in_workdir("cat-file", "-e", sha, check=False)
        return code == 0

    async def head_sha(self) -> str:
        _, out = await self._run_in_workdir("rev-parse", "HEAD")
        return out.strip()

    async def upstream_head_sha(self) -> str:
        """Return the SHA of the upstream default branch (``origin/HEAD``).

        This is the correct "new" side of an incremental diff: after ``fetch`` the
        remote-tracking ref is at the true upstream tip, whereas the local ``HEAD``
        may have been checked out to an arbitrary earlier commit.
        """
        _, out = await self._run_in_workdir("rev-parse", "origin/HEAD")
        return out.strip()

    async def resolve_sha(self, ref: str) -> str:
        _, out = await self._run_in_workdir("rev-parse", ref)
        return out.strip()

    # -- change discovery ----------------------------------------------------

    async def changed_paths(self, old_sha: str, new_sha: str) -> list[GitChange]:
        """Return file changes in ``old_sha..new_sha`` mapped to A/M/D/R.

        Uses ``--name-status`` with default rename detection, which emits ``A``
        (added), ``M`` (modified), ``D`` (deleted) and ``R###`` (renamed, with a
        similarity score) for paths that were moved with little content change.
        """
        _, out = await self._run_in_workdir("diff", "--name-status", f"{old_sha}..{new_sha}")
        changes: list[GitChange] = []
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            parts = line.split("\t")
            code = parts[0]
            if code.startswith("R"):
                if len(parts) == 3:
                    changes.append(GitChange(path=parts[2], old_path=parts[1], operation="R"))
                continue
            if len(parts) < 2:
                continue
            op = code[0] if code[0] in "AMD" else None
            if op is None:
                continue
            changes.append(GitChange(path=parts[1], old_path=None, operation=op))
        return changes

    async def renamed_paths(self, old_sha: str, new_sha: str) -> list[tuple[str, str]]:
        """Return (old_path, new_path) pairs for renames between two commits."""
        _, out = await self._run_in_workdir(
            "diff", "--name-status", "--diff-filter=R", "-M", f"{old_sha}..{new_sha}"
        )
        pairs: list[tuple[str, str]] = []
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) == 3 and parts[0].startswith("R"):
                pairs.append((parts[1], parts[2]))
        return pairs

    # -- content read ----------------------------------------------------------

    async def read_blob(self, ref: str, path: str) -> bytes:
        """Return the blob bytes for ``path`` at ``ref``."""
        _, out = await self._run_in_workdir("show", f"{ref}:{path}")
        return out.encode("utf-8")

    async def list_tree(self, ref: str, prefix: str = "") -> list[str]:
        """List tracked file paths under ``prefix`` at ``ref`` (paths include the prefix)."""
        args = ["ls-tree", "-r", "--name-only", ref]
        if prefix:
            args += ["--", prefix]
        _, out = await self._run_in_workdir(*args, check=False)
        return [line for line in out.splitlines() if line.strip()]

    # -- helpers -------------------------------------------------------------

    def _quarantine_path(self) -> Path:
        """First unused ``<workdir>.incomplete`` path beside the working directory."""
        base = self.workdir.with_name(f"{self.workdir.name}.incomplete")
        if not base.exists():
            return base
        for index in range(1, 1000):
            candidate = base.with_name(f"{base.name}.{index}")
            if not candidate.exists():
                return candidate
        raise DataCollectorError(f"too many quarantined clones beside {self.workdir}")

    async def _run_in_workdir(
        self, *args: str, check: bool = True, timeout: int = _DEFAULT_COMMAND_TIMEOUT
    ) -> tuple[int, str]:
        return await self._run("-C", str(self.workdir), *args, check=check, timeout=timeout)

    async def _run(
        self, *args: str, check: bool = True, timeout: int = _DEFAULT_COMMAND_TIMEOUT
    ) -> tuple[int, str]:
        cmd = ["git"] + list(args)
        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}

        def _sync() -> tuple[int, str]:
            # git mutates the index, refs and object store in place; two runs in the
            # same workdir would fight over index.lock. Every subprocess is therefore
            # serialized on the per-repo lock (held in a worker thread, so the event
            # loop itself is never blocked).
            with self._lock:
                proc = _subprocess_run(cmd, env=env, timeout=timeout)
                return proc.returncode, proc.stdout or ""

        code, out = await asyncio.to_thread(_sync)
        if check and code != 0:
            logger.error("git %s failed (%d): %s", " ".join(args), code, out)
            raise DataCollectorError(f"git {' '.join(args)} failed: {out.strip()[:200]}")
        return code, out


# Module-level registry of per-directory locks, so concurrent collectors targeting
# the same clone serialize on mutation.
_locks: dict[Path, threading.Lock] = {}


def _subprocess_run(
    cmd: list[str], env: dict[str, str], *, timeout: int = _DEFAULT_COMMAND_TIMEOUT
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        # Surface as DataCollectorError rather than letting TimeoutExpired escape:
        # the runner classifies by error type, and an unclassified exception would be
        # treated as an uncertain commit and keep the source leased.
        raise DataCollectorError(f"git {cmd[1] if len(cmd) > 1 else ''} timed out after {timeout}s") from None


__all__ = [
    "CheckpointUnreachableError",
    "GitChange",
    "GitWorkspace",
]
