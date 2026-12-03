"""A partially failed batch must not strand its source behind the cycle lease.

``cve-inc-001`` fetched 3076 paths and committed 3073 of them; three items
failed before raw persistence. ``runner.run_source`` deliberately leaves the
committed cursor untouched in that case so the next period replays the same
window (already-processed records short-circuit as duplicates, only the failed
items are retried). Releasing the lease is therefore required, not optional:
keeping it turns a 3-item hiccup into a permanently blocked source, because
every later batch for that source is refused while the lease file exists.

``PartialFailure`` must NOT join the in-cycle retry set: re-collecting the whole
batch to rescue three items would multiply a multi-minute cycle by the retry
budget.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from pipeline import cycle
from pipeline.persistence.models import Base, Source
from pipeline.persistence.runner import IngestionRunResult
from pipeline.storage import EvidenceStore

TARGET = "b" * 64


class _Collector:
    cursor_type = "git_commit"


class _Pipeline:
    def __init__(self) -> None:
        self.fetcher = _Fetcher()
        self.collector = _Collector()
        self.parser = object()


class _Fetcher:
    async def fetch(self, item: Any) -> Any:
        raise FileNotFoundError("synthetic fetch failure before persistence")


@pytest.fixture()
def session():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    try:
        with Session(engine) as value:
            yield value
    finally:
        engine.dispose()


async def _run(
    monkeypatch: pytest.MonkeyPatch,
    session: Any,
    store: EvidenceStore,
    result: Any,
    *,
    observed_fetch_failures: int = 0,
) -> tuple[dict[str, Any], list[str]]:
    calls: list[str] = []

    async def _execute_source(_session: Any, source_code: str, **_kwargs: Any) -> Any:
        calls.append(source_code)
        for index in range(observed_fetch_failures):
            try:
                await _kwargs["components"].fetcher.fetch(SimpleNamespace(native_id=str(index)))
            except FileNotFoundError:
                pass
        return result

    monkeypatch.setattr(cycle, "execute_source", _execute_source)
    source = Source(code="cve_project", name="synthetic", category="cve", adapter="cve_list_v5")
    session.add(source)
    session.flush()
    receipt, _relative, _digest = await cycle.run_cycle(
        session,
        source_code="cve_project",
        batch="synthetic-partial",
        target_sha256=TARGET,
        raw_store=None,
        repo_root=".",
        store=store,
        live=True,
        write_local=True,
        components=_Pipeline(),
    )
    return receipt, calls


@pytest.mark.asyncio
async def test_partial_failure_releases_the_lease(monkeypatch, session, tmp_path):
    store = EvidenceStore(tmp_path)
    result = IngestionRunResult(
        source_code="cve_project",
        run_id="00000000-0000-0000-0000-000000000000",
        status="failed",
        records_fetched=3076,
        records_new=3073,
        records_failed=3,
        error_type="PartialFailure",
        error_message="3 items failed",
    )

    receipt, calls = await _run(monkeypatch, session, store, result, observed_fetch_failures=3)

    assert calls == ["cve_project"], "a partially failed batch must not be re-collected in-cycle"
    assert receipt["result"]["status"] == "failed"
    assert receipt["result"]["error_type"] == "PartialFailure"
    assert receipt["committed_cursor"] is None
    assert list(store.review_root.glob("leases/*.processing.json")) == []
    assert (store.review_root / "cycles/synthetic-partial.completed.json").exists()


@pytest.mark.parametrize("observed", [0, 1])
async def test_partial_failure_without_complete_fetch_proof_keeps_lease(
    monkeypatch, session, tmp_path, observed
):
    store = EvidenceStore(tmp_path)
    result = IngestionRunResult(
        source_code="cve_project",
        run_id="00000000-0000-0000-0000-000000000000",
        status="failed",
        records_failed=2,
        error_type="PartialFailure",
    )
    await _run(monkeypatch, session, store, result, observed_fetch_failures=observed)
    assert len(list(store.review_root.glob("leases/*.processing.json"))) == 1


@pytest.mark.asyncio
async def test_unexplained_failure_still_preserves_the_lease(monkeypatch, session, tmp_path):
    """The conservative default must survive: unknown failures keep their lease."""
    store = EvidenceStore(tmp_path)
    result = IngestionRunResult(
        source_code="cve_project",
        run_id="00000000-0000-0000-0000-000000000000",
        status="failed",
        records_failed=1,
        error_type="IntegrityError",
    )

    await _run(monkeypatch, session, store, result)

    assert len(list(store.review_root.glob("leases/*.processing.json"))) == 1


def test_partial_failure_is_replayable_but_not_retryable() -> None:
    assert cycle._is_replayable_failure("PartialFailure")
    assert not cycle._is_uncommitted_failure("PartialFailure")
    for name in ("gaierror", "herror", "SSLError", "TransientCollectorError"):
        assert cycle._is_replayable_failure(name)
    for name in (None, "IntegrityError", "", 0):
        assert not cycle._is_replayable_failure(name)
