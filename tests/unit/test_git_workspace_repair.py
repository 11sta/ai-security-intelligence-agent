"""Regression tests for GitWorkspace clone-completeness handling.

An interrupted clone leaves a ``.git`` directory behind. Treating that as "already
cloned" makes every later cycle skip the clone and fail permanently, so
``ensure_cloned`` must decide completeness with git itself.

These tests drive a real local repository because the behaviour under test *is* the
git subprocess interaction; a stubbed runner could not distinguish a half-created
object store from a complete one.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from pipeline.sources.errors import DataCollectorError
from pipeline.sources.legacy.git_workspace import GitWorkspace


def _git(*args: str, cwd: Path) -> None:
    subprocess.run(
        ["git", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        env={"GIT_TERMINAL_PROMPT": "0", "PATH": "/usr/bin:/bin:/mingw64/bin", "HOME": str(cwd)},
    )


@pytest.fixture
def upstream(tmp_path: Path) -> Path:
    """A one-commit upstream repository that can be cloned."""
    origin = tmp_path / "upstream"
    origin.mkdir()
    _git("init", "-q", "-b", "main", cwd=origin)
    _git("config", "user.email", "test@example.invalid", cwd=origin)
    _git("config", "user.name", "test", cwd=origin)
    (origin / "README.md").write_text("seed\n", encoding="utf-8")
    _git("add", "-A", cwd=origin)
    _git("commit", "-qm", "seed", cwd=origin)
    return origin


def _workspace(tmp_path: Path, upstream: Path) -> GitWorkspace:
    return GitWorkspace(str(upstream), tmp_path / "repos", name="cve_project")


@pytest.mark.asyncio
async def test_first_call_clones(tmp_path: Path, upstream: Path) -> None:
    workspace = _workspace(tmp_path, upstream)
    await workspace.ensure_cloned()

    assert (workspace.workdir / ".git").is_dir()
    assert len(await workspace.head_sha()) == 40


@pytest.mark.asyncio
async def test_second_call_does_not_reclone(tmp_path: Path, upstream: Path) -> None:
    """A complete clone must be left alone, not quarantined and re-cloned."""
    workspace = _workspace(tmp_path, upstream)
    await workspace.ensure_cloned()
    first = await workspace.head_sha()

    await workspace.ensure_cloned()

    assert await workspace.head_sha() == first
    assert not list(workspace.root.glob("*.incomplete*"))


@pytest.mark.asyncio
async def test_interrupted_clone_is_repaired(tmp_path: Path, upstream: Path) -> None:
    """A leftover .git directory must not be mistaken for a usable clone.

    This is the observed production failure: HEAD pointed at a nonexistent
    ``.invalid`` ref and only a temporary pack remained, yet the old presence-only
    check returned early and the source stayed broken forever.
    """
    workspace = _workspace(tmp_path, upstream)
    await workspace.ensure_cloned()
    good_head = await workspace.head_sha()

    # Recreate exactly the shape an interrupted clone leaves behind.
    _git("checkout", "-q", "--detach", good_head, cwd=workspace.workdir)
    (workspace.workdir / ".git" / "HEAD").write_text("ref: refs/heads/.invalid\n", encoding="utf-8")

    await workspace.ensure_cloned()

    assert await workspace.head_sha() == good_head
    quarantined = list(workspace.root.glob("*.incomplete*"))
    assert len(quarantined) == 1, "the broken clone must be kept as evidence"


@pytest.mark.asyncio
async def test_second_interrupted_clone_gets_unique_quarantine(tmp_path: Path, upstream: Path) -> None:
    """shutil.move nests into an existing directory, so the name must be made unique."""
    workspace = _workspace(tmp_path, upstream)
    await workspace.ensure_cloned()
    good_head = await workspace.head_sha()

    for _ in range(2):
        (workspace.workdir / ".git" / "HEAD").write_text("ref: refs/heads/.invalid\n", encoding="utf-8")
        await workspace.ensure_cloned()

    quarantined = sorted(p.name for p in workspace.root.glob("*.incomplete*"))
    assert quarantined == ["cve_project.incomplete", "cve_project.incomplete.1"]
    assert await workspace.head_sha() == good_head


def test_quarantine_path_is_unique_without_touching_disk(tmp_path: Path) -> None:
    workspace = GitWorkspace("https://example.invalid/x.git", tmp_path, name="s")
    assert workspace._quarantine_path().name == "s.incomplete"
    assert workspace._quarantine_path() == workspace._quarantine_path()


def test_subprocess_timeout_is_classified(monkeypatch: pytest.MonkeyPatch) -> None:
    """A git timeout must arrive as DataCollectorError, never as bare TimeoutExpired.

    The runner classifies failures by error type; an unclassified exception is read
    as an uncertain commit and keeps the source leased. ``subprocess.run`` is faked
    because whether a real clone of an unresolvable host times out or fails DNS
    first is a race — the contract under test is the classification, not git.
    """
    from pipeline.sources.legacy import git_workspace

    def _time_out(*args: object, **kwargs: object) -> None:
        raise subprocess.TimeoutExpired(cmd="git", timeout=1)

    monkeypatch.setattr(git_workspace.subprocess, "run", _time_out)

    with pytest.raises(DataCollectorError, match="timed out after 1s"):
        git_workspace._subprocess_run(["git", "clone", "x"], {}, timeout=1)
