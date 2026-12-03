"""Hermetic scheduler state and child cancellation checks; no live service."""

import asyncio

import pytest

from pipeline.processing_scheduler import ProcessingChildError, ProcessingSchedule, ProcessingScheduler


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
    with pytest.raises(ValueError):
        ProcessingSchedule(
            **{
                **plan(tmp_path).model_dump(),
                "source_code": "checkpoint_ai_research",
                "quality_cna_source": "cve_project",
            }
        )


async def test_quality_schedule_rejects_unbound_success_claim(tmp_path, monkeypatch):
    import hashlib

    schedule = ProcessingSchedule(
        **{
            **plan(tmp_path).model_dump(),
            "source_code": "checkpoint_ai_research",
            "timeout_seconds": 300,
            "quality_cna_source": "cve_project",
        }
    )
    subject = ProcessingScheduler(tmp_path, (schedule,), live=True, write_local=True)

    async def child(current, batch):
        cycle_path = subject.store.write_json(
            f"cycles/{batch}.completed.json",
            {
                "batch": batch,
                "source_code": current.source_code,
                "target_sha256": "a" * 64,
                "outcome": "A_TRANSACTION_COMMITTED",
                "result": {"status": "completed"},
            },
        )
        cycle_hash = hashlib.sha256(cycle_path.read_bytes()).hexdigest()
        quality_path = subject.store.write_json(
            f"postprocess/{batch}.completed.json",
            {
                "cycle_receipt": f"cycles/{batch}.completed.json",
                "cycle_sha256": cycle_hash,
                "target_sha256": "a" * 64,
                "source_code": current.source_code,
                "human_quality": None,
                "c_written": False,
                "state": "QUALITY_JOB_READY",
            },
        )
        return {
            "status": "completed",
            "receipt": f"cycles/{batch}.completed.json",
            "receipt_sha256": cycle_hash,
            "target_sha256": "a" * 64,
            "quality": {
                "state": "QUALITY_JOB_READY",
                "receipt": f"postprocess/{batch}.completed.json",
                "receipt_sha256": hashlib.sha256(quality_path.read_bytes()).hexdigest(),
            },
        }

    monkeypatch.setattr(subject, "_child", child)
    await subject._run(schedule)
    assert subject.scheduler.get_job(schedule.source_code).next_run_time is None
    paused = list((subject.store.review_root / "cycles").glob("*.scheduler-paused.json"))
    assert len(paused) == 1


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


@pytest.mark.parametrize(
    "payload, expected",
    [
        (b'{"status":"paused","error_type":"IngestionBusyError"}', "IngestionBusyError"),
        (b'{"error_type":"secret-password","message":"credential"}', None),
        (b'{"error_type":["credential"]}', None),
        (b'{"error_type":null}', None),
        (b'[{"error_type":"IngestionBusyError"}]', None),
        (b"not-json-credential", None),
        (b"x" * 8193, None),
        (b"\xff", None),
    ],
)
async def test_nonzero_child_preserves_only_allowed_error_type(tmp_path, monkeypatch, payload, expected):
    import json

    subject = scheduler(tmp_path)

    class Child:
        returncode = 1

        async def communicate(self):
            return payload, None

    async def spawn(*args, **kwargs):
        return Child()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    await subject._run(plan(tmp_path))
    files = list((subject.store.review_root / "cycles").glob("*.scheduler-paused.json"))
    assert len(files) == 1
    encoded = files[0].read_text()
    retained = json.loads(encoded)
    assert retained["error_type"] == "ProcessingChildError"
    assert retained.get("child_error_type") == expected
    assert retained["retry_requested"] is False
    assert "credential" not in encoded and "password" not in encoded


def completion(subject, schedule, batch):
    import hashlib

    relative = f"cycles/{batch}.completed.json"
    path = subject.store.write_json(
        relative,
        {
            "batch": batch,
            "source_code": schedule.source_code,
            "target_sha256": "a" * 64,
            "outcome": "A_TRANSACTION_COMMITTED",
            "result": {"status": "completed"},
        },
    )
    return {
        "status": "completed",
        "receipt": relative,
        "receipt_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "target_sha256": "a" * 64,
    }


def multiple(tmp_path):
    first = plan(tmp_path)
    second = first.model_copy(update={"source_code": "second"})
    return ProcessingScheduler(tmp_path, (first, second), live=True, write_local=True), first, second


async def test_simultaneous_sources_do_not_start_competing_children(tmp_path, monkeypatch):
    subject, first, second = multiple(tmp_path)
    active = 0
    maximum = 0
    calls = []

    async def child(schedule, batch):
        nonlocal active, maximum
        active += 1
        maximum = max(maximum, active)
        calls.append(schedule.source_code)
        await asyncio.sleep(0)
        active -= 1
        return completion(subject, schedule, batch)

    monkeypatch.setattr(subject, "_child", child)
    await asyncio.gather(subject._run(first), subject._run(second))
    assert maximum == 1 and calls == [first.source_code, second.source_code]
    assert not list((subject.store.review_root / "cycles").glob("*.scheduler-paused.json"))


async def test_cancelled_waiter_does_not_kill_owner_or_leak_queue(tmp_path, monkeypatch):
    subject, first, second = multiple(tmp_path)
    entered, release = asyncio.Event(), asyncio.Event()
    calls = []

    async def child(schedule, batch):
        calls.append(schedule.source_code)
        if len(calls) == 1:
            entered.set()
            await release.wait()
        return completion(subject, schedule, batch)

    monkeypatch.setattr(subject, "_child", child)
    owner = asyncio.create_task(subject._run(first))
    await entered.wait()
    waiter = asyncio.create_task(subject._run(second))
    await asyncio.sleep(0)
    waiter.cancel()
    with pytest.raises(asyncio.CancelledError):
        await waiter
    assert calls == [first.source_code] and not owner.done()
    release.set()
    await owner
    await subject._run(first)
    assert calls == [first.source_code, first.source_code]


async def test_failed_child_releases_queue_without_retry(tmp_path, monkeypatch):
    subject, first, second = multiple(tmp_path)
    calls = []

    async def child(schedule, batch):
        calls.append(schedule.source_code)
        if schedule.source_code == first.source_code:
            raise ProcessingChildError("IngestionBusyError")
        return completion(subject, schedule, batch)

    monkeypatch.setattr(subject, "_child", child)
    await asyncio.gather(subject._run(first), subject._run(second))
    assert calls == [first.source_code, second.source_code]
    assert len(list((subject.store.review_root / "cycles").glob("*.scheduler-paused.json"))) == 1


async def test_bounded_queue_timeout_does_not_release_another_owner(tmp_path, monkeypatch):
    subject, first, second = multiple(tmp_path)
    entered, release = asyncio.Event(), asyncio.Event()
    calls = []

    async def child(schedule, batch):
        calls.append(schedule.source_code)
        entered.set()
        await release.wait()
        return completion(subject, schedule, batch)

    monkeypatch.setattr(subject, "_child", child)
    owner = asyncio.create_task(subject._run(first))
    await entered.wait()
    subject._queue_budget_seconds = 0.01
    await subject._run(second)
    assert calls == [first.source_code] and not owner.done() and subject._processing_lock.locked()
    release.set()
    await owner
    assert not subject._processing_lock.locked()
    assert len(list((subject.store.review_root / "cycles").glob("*.scheduler-paused.json"))) == 1


async def test_cancelled_owner_releases_queue_for_other_source(tmp_path, monkeypatch):
    subject, first, second = multiple(tmp_path)
    entered = asyncio.Event()

    async def child(schedule, batch):
        if schedule.source_code == first.source_code:
            entered.set()
            await asyncio.Future()
        return completion(subject, schedule, batch)

    monkeypatch.setattr(subject, "_child", child)
    owner = asyncio.create_task(subject._run(first))
    await entered.wait()
    owner.cancel()
    with pytest.raises(asyncio.CancelledError):
        await owner
    await subject._run(second)
    assert not subject._processing_lock.locked()
