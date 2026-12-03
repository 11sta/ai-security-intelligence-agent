"""Regression tests for bounded retry in ``pipeline.cycle``.

Only failures that provably precede any business-row commit may be retried,
because collection runs before the runner's first ``session.commit()``. Any
other error class must surface immediately, otherwise an unexplained
interruption could be replayed on top of a commit nobody can see.
"""

from __future__ import annotations

import dataclasses
from typing import Any

import pytest

from pipeline import cycle


class _Pipeline:
    def __init__(self) -> None:
        self.fetcher = object()
        self.collector = object()
        self.parser = object()


def _pipeline() -> Any:
    return _Pipeline()


def _result(status: str, error_type: str | None) -> Any:
    return dataclasses.make_dataclass(
        "IngestionRunResult",
        [("status", str), ("error_type", str | None), ("collected_count", int)],
        frozen=True,
    )(status, error_type, 0)


class _Recorder:
    def __init__(self, results: list[Any]) -> None:
        self.results = list(results)
        self.calls = 0
        self.trackers: list[object] = []

    async def __call__(self, session: Any, source_code: str, **kwargs: Any) -> Any:
        self.calls += 1
        self.trackers.append(kwargs["components"])
        if self.results:
            return self.results.pop(0)
        raise AssertionError("unexpected extra collection attempt")


async def _run(
    monkeypatch: pytest.MonkeyPatch, results: list[Any]
) -> tuple[Any, Any, list[str], _Recorder, list[float]]:
    recorder = _Recorder(results)
    delays: list[float] = []

    async def _sleep(seconds: float) -> None:
        delays.append(seconds)

    monkeypatch.setattr(cycle, "execute_source", recorder)
    monkeypatch.setattr(cycle.asyncio, "sleep", _sleep)
    selected = _pipeline()
    result, tracked, attempts = await cycle._collect_with_bounded_retry(
        object(),
        source_code="langchain_forum",
        selected=selected,
        raw_store=None,  # type: ignore[arg-type]
        repo_root=".",
        include_test_data=False,
    )
    return result, tracked, attempts, recorder, delays


@pytest.mark.asyncio
async def test_transient_timeout_is_retried_then_succeeds(monkeypatch: pytest.MonkeyPatch) -> None:
    result, _tracked, attempts, recorder, delays = await _run(
        monkeypatch, [_result("failed", "TimeoutError"), _result("completed", None)]
    )

    assert recorder.calls == 2
    assert attempts == ["TimeoutError", "completed"]
    assert delays == [2.0]
    assert result.status == "completed"


@pytest.mark.asyncio
async def test_retry_budget_is_bounded_to_three_attempts(monkeypatch: pytest.MonkeyPatch) -> None:
    result, _tracked, attempts, recorder, delays = await _run(
        monkeypatch, [_result("failed", "TransientCollectorError")] * 5
    )

    assert recorder.calls == cycle._RETRY_LIMIT == 3
    assert attempts == ["TransientCollectorError"] * 3
    assert delays == [2.0, 4.0]
    assert result.error_type == "TransientCollectorError"


@pytest.mark.asyncio
async def test_unlisted_failure_is_not_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    """An unexplained interruption keeps the original conservative behaviour."""
    result, _tracked, attempts, recorder, delays = await _run(
        monkeypatch, [_result("failed", "IntegrityError"), _result("completed", None)]
    )

    assert recorder.calls == 1
    assert attempts == ["IntegrityError"]
    assert delays == []
    assert result.error_type == "IntegrityError"


@pytest.mark.asyncio
async def test_failed_no_error_type_is_not_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    result, _tracked, attempts, recorder, delays = await _run(
        monkeypatch, [_result("failed", None), _result("completed", None)]
    )

    assert recorder.calls == 1
    assert attempts == ["failed"]
    assert delays == []


@pytest.mark.asyncio
async def test_each_attempt_uses_a_fresh_fetcher_tracker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    result, tracked, _attempts, recorder, _delays = await _run(
        monkeypatch, [_result("failed", "ConnectionError"), _result("completed", None)]
    )

    assert recorder.trackers[0] is not recorder.trackers[1]
    assert tracked is not recorder.trackers[0]
    assert result.status == "completed"


def test_backoff_is_exponential_and_capped() -> None:
    assert [cycle._retry_delay_seconds(n) for n in range(1, 6)] == [2.0, 4.0, 8.0, 8.0, 8.0]


def test_only_proven_uncommitted_classes_are_retryable() -> None:
    for name in ("TransientCollectorError", "TimeoutError", "ConnectionError", "OSError"):
        assert cycle._is_uncommitted_failure(name)
    for name in (None, "IntegrityError", "ConfigCollectorError", "", 0):
        assert not cycle._is_uncommitted_failure(name)


def test_resolver_and_tls_failures_are_treated_as_uncommitted() -> None:
    """A DNS or TLS failure during the fetch cannot have written business rows.

    ``runner.run_source`` records ``type(exc).__name__``, so these arrive as
    lowercase "gaierror" and "SSLError"; missing them stranded a source for the
    entire outage instead of releasing the lease.
    """
    for name in ("gaierror", "herror", "SSLError"):
        assert cycle._is_uncommitted_failure(name)
