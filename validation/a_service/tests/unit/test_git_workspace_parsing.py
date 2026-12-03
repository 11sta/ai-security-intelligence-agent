"""Unit tests for GitWorkspace output parsing and subprocess failure handling.

The real-git behaviour is covered in the integration layer; here the subprocess is
replaced with canned output so the ``name-status`` parsing branches (rename, unknown
operation, truncated line) and the failure path can be asserted deterministically.
"""

from __future__ import annotations

import subprocess

import pytest

from app.collectors import git_workspace
from app.collectors.errors import DataCollectorError
from app.collectors.git_workspace import GitChange, GitWorkspace


def _workspace(tmp_path, monkeypatch, out: str, code: int = 0) -> GitWorkspace:
    workspace = GitWorkspace("https://example.invalid/x.git", tmp_path, name="ws")

    async def fake_run(*args: str, check: bool = True, timeout: int = 120) -> tuple[int, str]:
        return code, out

    monkeypatch.setattr(workspace, "_run_in_workdir", fake_run)
    monkeypatch.setattr(workspace, "_run", fake_run)
    return workspace


@pytest.mark.asyncio
async def test_changed_paths_parses_add_modify_delete_and_rename(tmp_path, monkeypatch) -> None:
    out = (
        "A\tcves/2026/1xxx/CVE-2026-0001.json\n"
        "M\tcves/2026/1xxx/CVE-2026-0002.json\n"
        "D\tcves/2026/1xxx/CVE-2026-0003.json\n"
        "R100\tcves/2025/1xxx/old.json\tcves/2025/1xxx/new.json\n"
        "R100\tcves/2025/1xxx/truncated.json\n"  # rename without a target: skipped
        "T\tcves/2025/1xxx/typechange.json\n"  # unsupported operation: skipped
        "\n"
        "   \n"
        "X"
    )
    workspace = _workspace(tmp_path, monkeypatch, out)

    changes = await workspace.changed_paths("aaa", "bbb")

    assert changes == [
        GitChange(path="cves/2026/1xxx/CVE-2026-0001.json", old_path=None, operation="A"),
        GitChange(path="cves/2026/1xxx/CVE-2026-0002.json", old_path=None, operation="M"),
        GitChange(path="cves/2026/1xxx/CVE-2026-0003.json", old_path=None, operation="D"),
        GitChange(
            path="cves/2025/1xxx/new.json",
            old_path="cves/2025/1xxx/old.json",
            operation="R",
        ),
    ]


@pytest.mark.asyncio
async def test_renamed_paths_returns_only_complete_rename_triples(tmp_path, monkeypatch) -> None:
    out = "R100\told.json\tnew.json\nR100\tonly-one.json\nM\tunrelated.json"
    workspace = _workspace(tmp_path, monkeypatch, out)

    assert await workspace.renamed_paths("aaa", "bbb") == [("old.json", "new.json")]


@pytest.mark.asyncio
async def test_is_reachable_is_false_when_git_exits_nonzero(tmp_path, monkeypatch) -> None:
    workspace = _workspace(tmp_path, monkeypatch, "", code=1)

    assert await workspace.is_reachable("deadbeef") is False


@pytest.mark.asyncio
async def test_list_tree_filters_blank_lines(tmp_path, monkeypatch) -> None:
    workspace = _workspace(tmp_path, monkeypatch, "a.json\n\nb.json\n  \n")

    assert await workspace.list_tree("HEAD", "cves/") == ["a.json", "b.json"]


@pytest.mark.asyncio
async def test_run_raises_data_collector_error_on_failure(tmp_path, monkeypatch) -> None:
    def failing_run(
        cmd: list[str], env: dict[str, str], *, timeout: int = 120
    ) -> subprocess.CompletedProcess[str]:
        assert timeout == 120
        return subprocess.CompletedProcess(cmd, 128, "", "fatal: not a git repository")

    monkeypatch.setattr(git_workspace, "_subprocess_run", failing_run)
    workspace = GitWorkspace("https://example.invalid/x.git", tmp_path, name="ws")

    with pytest.raises(DataCollectorError, match="git rev-parse HEAD failed"):
        await workspace._run("rev-parse", "HEAD")


@pytest.mark.asyncio
async def test_run_returns_output_when_check_disabled(tmp_path, monkeypatch) -> None:
    def failing_run(
        cmd: list[str], env: dict[str, str], *, timeout: int = 120
    ) -> subprocess.CompletedProcess[str]:
        assert timeout == 120
        return subprocess.CompletedProcess(cmd, 1, "", "nope")

    monkeypatch.setattr(git_workspace, "_subprocess_run", failing_run)
    workspace = GitWorkspace("https://example.invalid/x.git", tmp_path, name="ws")

    code, _ = await workspace._run("cat-file", "-e", "deadbeef", check=False)

    assert code == 1


@pytest.mark.asyncio
async def test_ensure_cloned_does_not_clone_when_head_resolves(tmp_path, monkeypatch) -> None:
    workdir = tmp_path / "ws"
    (workdir / ".git").mkdir(parents=True)
    workspace = GitWorkspace("https://example.invalid/x.git", tmp_path, name="ws")

    calls = []

    def resolved_head(cmd, env, *, timeout=120):
        calls.append(cmd)
        assert timeout == 120
        return subprocess.CompletedProcess(cmd, 0, "a" * 40, "")

    monkeypatch.setattr(git_workspace, "_subprocess_run", resolved_head)

    await workspace.ensure_cloned()
    assert calls == [["git", "-C", str(workdir), "rev-parse", "--verify", "HEAD"]]


@pytest.mark.asyncio
async def test_fetch_includes_depth_when_requested(tmp_path, monkeypatch) -> None:
    captured: list[tuple[str, ...]] = []
    timeouts: list[int] = []
    workspace = GitWorkspace("https://example.invalid/x.git", tmp_path, name="ws")

    async def capture(*args: str, check: bool = True, timeout: int = 120) -> tuple[int, str]:
        captured.append(args)
        timeouts.append(timeout)
        return 0, ""

    monkeypatch.setattr(workspace, "_run", capture)

    await workspace.fetch(depth=1)

    assert captured == [("-C", str(workspace.workdir), "fetch", "--prune", "origin", "--depth=1")]
    assert timeouts == [120]
