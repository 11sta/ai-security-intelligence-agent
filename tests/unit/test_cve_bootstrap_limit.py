"""CVE bootstrap budgets reject incomplete scopes rather than committing HEAD."""

from __future__ import annotations

import asyncio

import pytest

from pipeline.sources.errors import ConfigCollectorError
from pipeline.sources.legacy.cve_list_v5 import CVEListV5Collector


class _StubWorkspace:
    """Minimal GitWorkspace surface used by ``CVEListV5Collector.collect``."""

    repo_url = "https://example.invalid/cvelistV5.git"

    def __init__(self, paths: list[str]) -> None:
        self._paths = paths
        self.fetched = False

    async def ensure_cloned(self) -> None:
        return None

    async def fetch(self) -> None:
        self.fetched = True

    async def upstream_head_sha(self) -> str:
        return "0" * 40

    async def list_tree(self, ref: str, prefix: str = "") -> list[str]:
        return list(self._paths)

    async def is_reachable(self, sha: str) -> bool:
        return True

    async def changed_paths(self, old_sha: str, new_sha: str):  # pragma: no cover - unused
        return []


def _paths(year: int, count: int) -> list[str]:
    return [f"cves/{year}/{(i // 1000)}xxx/CVE-{year}-{i:04d}.json" for i in range(1, count + 1)]


def _collect(collector: CVEListV5Collector, committed: str | None = None):
    return asyncio.run(collector.collect(committed))


def test_unbounded_bootstrap_keeps_every_path() -> None:
    paths = _paths(2026, 12)
    batch = _collect(CVEListV5Collector(_StubWorkspace(paths), bootstrap_years=1))
    assert len(batch.items) == 12
    assert batch.successful_noop is False
    assert all(item.metadata["bootstrap"] is True for item in batch.items)


def test_bootstrap_over_budget_has_no_partial_batch_or_head_checkpoint() -> None:
    paths = _paths(2026, 10)
    collector = CVEListV5Collector(_StubWorkspace(paths), bootstrap_years=1, bootstrap_max_items=3)
    with pytest.raises(ConfigCollectorError, match="no checkpoint produced"):
        _collect(collector)
    # An explicit complete budget can recover every path; no older identity was
    # silently acknowledged by a truncated batch in the failed call.
    complete = _collect(CVEListV5Collector(_StubWorkspace(paths), bootstrap_max_items=10))
    assert {item.native_id for item in complete.items} == {f"CVE-2026-{i:04d}" for i in range(1, 11)}
    assert complete.candidate_checkpoint.value == "0" * 40


def test_bootstrap_limit_above_total_is_a_noop() -> None:
    paths = _paths(2026, 4)
    collector = CVEListV5Collector(_StubWorkspace(paths), bootstrap_years=1, bootstrap_max_items=100)
    batch = _collect(collector)
    assert len(batch.items) == 4


def test_bootstrap_limit_equal_to_total_is_exact() -> None:
    paths = _paths(2026, 5)
    collector = CVEListV5Collector(_StubWorkspace(paths), bootstrap_years=1, bootstrap_max_items=5)
    assert len(_collect(collector).items) == 5


@pytest.mark.parametrize("bad", [0, -1, -100, True, False, 1.5, "3"])
def test_non_positive_bootstrap_limit_is_rejected(bad: int) -> None:
    with pytest.raises(ValueError, match="bootstrap_max_items"):
        CVEListV5Collector(_StubWorkspace([]), bootstrap_max_items=bad)


def test_limit_does_not_truncate_incremental_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    """A committed cursor means incremental diffs; the bootstrap bound must not apply."""
    collector = CVEListV5Collector(_StubWorkspace([]), bootstrap_years=1, bootstrap_max_items=1)
    changes = [type("Change", (), {"path": p, "operation": "A", "old_path": None})() for p in _paths(2026, 4)]

    async def fake_changed_paths(old_sha: str, new_sha: str):
        return changes

    monkeypatch.setattr(collector.workspace, "changed_paths", fake_changed_paths)
    batch = _collect(collector, committed="a" * 40)
    assert len(batch.items) == 4
    assert all(item.metadata.get("bootstrap") is None for item in batch.items)


def test_over_budget_cannot_discard_older_numeric_identifiers() -> None:
    paths = [
        "cves/2026/0xxx/CVE-2026-0001.json",
        "cves/2026/9xxx/CVE-2026-9999.json",
        "cves/2026/10xxx/CVE-2026-10001.json",
        "cves/2026/111xxx/CVE-2026-111999.json",
    ]
    collector = CVEListV5Collector(_StubWorkspace(paths), bootstrap_years=1, bootstrap_max_items=2)
    with pytest.raises(ConfigCollectorError, match="exceeds configured item budget"):
        _collect(collector)


def test_empty_tree_reports_successful_noop() -> None:
    batch = _collect(CVEListV5Collector(_StubWorkspace([]), bootstrap_max_items=5))
    assert batch.items == ()
    assert batch.successful_noop is True
