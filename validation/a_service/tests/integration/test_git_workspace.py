"""Integration tests for GitWorkspace against a real local ``git`` repository.

Where ``tests/unit/test_git_workspace_parsing.py`` stubs the subprocess, these tests
drive the actual ``git`` binary through a real clone, so the clone/fetch/checkout
lifecycle, A/M/D/R diffing and blob reads are exercised for real (no network: the
"remote" is a local fixture repository).
"""

from __future__ import annotations

import pytest

from app.collectors.git_workspace import GitWorkspace
from tests.fixtures.git_fixture import build_fixture_repo


@pytest.fixture()
def repo(tmp_path):
    return build_fixture_repo(tmp_path)


@pytest.fixture()
def workspace(tmp_path, repo) -> GitWorkspace:
    repo_dir, _ = repo
    return GitWorkspace(str(repo_dir), tmp_path / "ws", name="cve")


@pytest.mark.asyncio
async def test_clone_fetch_and_refs(workspace: GitWorkspace, repo) -> None:
    _repo_dir, shas = repo

    await workspace.ensure_cloned()
    await workspace.fetch()

    assert await workspace.upstream_head_sha() == shas["c3"]
    assert await workspace.resolve_sha("HEAD") == shas["c3"]


@pytest.mark.asyncio
async def test_checkout_moves_head_but_not_upstream(workspace: GitWorkspace, repo) -> None:
    _repo_dir, shas = repo
    await workspace.ensure_cloned()
    await workspace.fetch()

    await workspace.checkout(shas["c2"])

    # The local HEAD moves; origin/HEAD (the incremental diff target) must not.
    assert await workspace.head_sha() == shas["c2"]
    assert await workspace.upstream_head_sha() == shas["c3"]


@pytest.mark.asyncio
async def test_changed_paths_reports_add_and_modify(workspace: GitWorkspace, repo) -> None:
    _repo_dir, shas = repo
    await workspace.ensure_cloned()
    await workspace.fetch()

    changes = await workspace.changed_paths(shas["c1"], shas["c2"])

    by_op = {(c.operation, c.path) for c in changes}
    assert ("A", "cves/2025/1xxx/CVE-2025-0002.json") in by_op
    assert ("M", "cves/2025/1xxx/CVE-2025-0001.json") in by_op


@pytest.mark.asyncio
async def test_changed_paths_reports_rename_and_delete(workspace: GitWorkspace, repo) -> None:
    _repo_dir, shas = repo
    await workspace.ensure_cloned()
    await workspace.fetch()

    changes = await workspace.changed_paths(shas["c2"], shas["c3"])

    renames = [c for c in changes if c.operation == "R"]
    assert [c.old_path for c in renames] == ["cves/2025/1xxx/CVE-2025-0002.json"]
    assert [c.path for c in renames] == ["cves/2025/1xxx/CVE-2025-0009.json"]
    assert ("D", "cves/2025/1xxx/CVE-2025-0001.json") in {(c.operation, c.path) for c in changes}

    assert await workspace.renamed_paths(shas["c2"], shas["c3"]) == [
        ("cves/2025/1xxx/CVE-2025-0002.json", "cves/2025/1xxx/CVE-2025-0009.json")
    ]


@pytest.mark.asyncio
async def test_read_blob_and_list_tree(workspace: GitWorkspace, repo) -> None:
    _repo_dir, shas = repo
    await workspace.ensure_cloned()
    await workspace.fetch()

    blob = await workspace.read_blob(shas["c2"], "cves/2025/1xxx/CVE-2025-0001.json")
    assert b"CVE-2025-0001" in blob

    tree = await workspace.list_tree(shas["c3"], "cves/")
    assert any(path.endswith("CVE-2025-0009.json") for path in tree)
    assert all(not path.startswith("/") for path in tree)


@pytest.mark.asyncio
async def test_is_reachable_reflects_the_object_store(workspace: GitWorkspace, repo) -> None:
    _repo_dir, shas = repo
    await workspace.ensure_cloned()
    await workspace.fetch()

    assert await workspace.is_reachable(shas["c1"]) is True
    assert await workspace.is_reachable("0" * 40) is False
