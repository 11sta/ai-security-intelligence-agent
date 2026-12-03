"""Hermetic scheduler state and child cancellation checks; no live service."""

import asyncio

import pytest

from pipeline.processing_scheduler import ProcessingSchedule, ProcessingScheduler


def plan(tmp_path, enabled=True):
    return ProcessingSchedule(
        source_code="synthetic",
        database="isolated",
        role="restricted",
        raw_root=str(tmp_path / "data/raw"),
        repo_root=str(tmp_path / "data/repo"),
        interval_seconds=600,
        enabled=enabled,
    )


def scheduler(tmp_path, enabled=True):
    return ProcessingScheduler(tmp_path, (plan(tmp_path, enabled),), live=True, write_local=True)


def test_default_off_consent_and_bounded_configuration(tmp_path):
    with pytest.raises(PermissionError):
        ProcessingScheduler(tmp_path, (plan(tmp_path),))
    assert scheduler(tmp_path, False).scheduler.get_jobs() == []
    with pytest.raises(ValueError):
        ProcessingSchedule(**{**plan(tmp_path).model_dump(), "timeout_seconds": 301})


@pytest.mark.parametrize("error", [RuntimeError, TimeoutError, asyncio.CancelledError])
async def test_failure_pauses_once_and_retains_uncertainty(tmp_path, monkeypatch, error):
    subject = scheduler(tmp_path)
    calls = []

    async def child(schedule, batch):
        calls.append(batch)
        raise error()

    monkeypatch.setattr(subject, "_child", child)
    if error is asyncio.CancelledError:
        with pytest.raises(asyncio.CancelledError):
            await subject._run(plan(tmp_path))
    else:
        await subject._run(plan(tmp_path))
    assert len(calls) == 1
    assert subject.scheduler.get_job("synthetic").next_run_time is None
    assert list((subject.store.review_root / "cycles").glob("*.scheduler-paused.json"))


async def test_success_requires_matching_saved_completion(tmp_path, monkeypatch):
    import hashlib

    subject = scheduler(tmp_path)

    async def child(schedule, batch):
        relative = f"cycles/{batch}.completed.json"
        receipt = {
            "batch": batch,
            "source_code": "synthetic",
            "target_sha256": "a" * 64,
            "outcome": "A_TRANSACTION_COMMITTED",
            "result": {"status": "completed"},
        }
        path = subject.store.write_json(relative, receipt)
        return {
            "status": "completed",
            "receipt": relative,
            "receipt_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "target_sha256": "a" * 64,
        }

    monkeypatch.setattr(subject, "_child", child)
    await subject._run(plan(tmp_path))
    assert not list((subject.store.review_root / "cycles").glob("*.scheduler-paused.json"))


async def test_timeout_kills_only_owned_child(tmp_path, monkeypatch):
    subject = scheduler(tmp_path)

    class Child:
        returncode = None
        killed = False

        async def communicate(self):
            raise TimeoutError()

        def kill(self):
            self.killed = True

        async def wait(self):
            self.returncode = -9

    child = Child()

    async def spawn(*args, **kwargs):
        assert args[:4] == (__import__("sys").executable, "-m", "pipeline.collect", "--source")
        return child

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    with pytest.raises(TimeoutError):
        await subject._child(plan(tmp_path), "one")
    assert child.killed and child.returncode == -9
