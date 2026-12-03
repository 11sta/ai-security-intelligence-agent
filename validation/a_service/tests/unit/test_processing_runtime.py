"""Configuration/entrypoint tests never start a live service or connect to a DB."""

import hashlib
import json
from pathlib import Path

import pytest

from pipeline import processing_runtime as runtime


def payload(enabled=False):
    return {
        "schedules": [
            {
                "source_code": "synthetic",
                "database": "isolated",
                "role": "restricted",
                "raw_root": "data/raw",
                "repo_root": "data/repo",
                "interval_seconds": 600,
                "enabled": enabled,
            }
        ]
    }


def config(tmp_path, value=None):
    path = tmp_path / "data/pipeline-config/processing.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(payload() if value is None else value), encoding="utf-8")
    return path, hashlib.sha256(path.read_bytes()).hexdigest()


def forbidden(*_args, **_kwargs):
    pytest.fail("service/DB/network must remain inactive")


def test_check_and_default_have_no_effect(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(runtime, "ProcessingScheduler", forbidden)
    monkeypatch.setattr("pipeline.collect.create_engine", forbidden)
    monkeypatch.setattr(runtime, "load_plan", forbidden)
    assert runtime.main(["--check"]) == 0
    assert json.loads(capsys.readouterr().out)["service_started"] is False
    assert not (tmp_path / "data").exists()
    with pytest.raises(SystemExit) as exc:
        runtime.main([])
    assert exc.value.code == 2


@pytest.mark.parametrize(
    "args",
    [
        ["--check", "--live"],
        ["--serve", "--plan", "processing.json", "--plan-sha256", "a" * 64],
        ["--validate-plan", "--plan", "processing.json", "--plan-sha256", "a" * 64, "--live"],
    ],
)
def test_missing_consent_or_conflicting_modes_rejected(args):
    with pytest.raises(SystemExit) as exc:
        runtime.main(args)
    assert exc.value.code == 2


def test_disabled_plan_resolves_paths_without_creating_evidence(tmp_path):
    path, digest = config(tmp_path)
    plan = runtime.load_plan(path, workspace=tmp_path, sha256=digest)
    assert plan.schedules[0].enabled is False
    assert Path(plan.schedules[0].raw_root) == tmp_path / "data/raw"
    assert not (tmp_path / "data/raw").exists()


@pytest.mark.parametrize(
    "case",
    ["digest", "outside", "oversized", "duplicate-key", "duplicate-source", "secret", "path"],
)
def test_invalid_configuration_is_rejected(tmp_path, case):
    value = payload()
    if case == "duplicate-source":
        value["schedules"].append(value["schedules"][0].copy())
    elif case == "secret":
        value["database_url"] = "secret-must-not-be-logged"
    elif case == "path":
        value["schedules"][0]["raw_root"] = str(tmp_path.parent / "outside")
    path, digest = config(tmp_path, value)
    if case == "digest":
        digest = "a" * 64
    elif case == "outside":
        moved = tmp_path / "processing.json"
        path.rename(moved)
        path = moved
    elif case in {"oversized", "duplicate-key"}:
        content = b" " * 100001 if case == "oversized" else b'{"schedules":[],"schedules":[]}'
        path.write_bytes(content)
        digest = hashlib.sha256(content).hexdigest()
    with pytest.raises(ValueError):
        runtime.load_plan(path, workspace=tmp_path, sha256=digest)


def test_validate_is_offline_and_does_not_reveal_rejected_fields(tmp_path, monkeypatch, capsys):
    path, digest = config(tmp_path)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(runtime, "ProcessingScheduler", forbidden)
    monkeypatch.setattr("pipeline.collect.create_engine", forbidden)
    args = ["--validate-plan", "--plan", str(path), "--plan-sha256", digest]
    assert runtime.main(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["enabled_count"] == 0 and not result["source_admission_verified"]
    path.write_text(json.dumps({**payload(), "secret": "never-echo-this"}), encoding="utf-8")
    args[-1] = hashlib.sha256(path.read_bytes()).hexdigest()
    assert runtime.main(args) == 1
    result = capsys.readouterr().out
    assert "never-echo-this" not in result and "ValidationError" in result


@pytest.mark.parametrize(
    "live,url",
    [
        (False, ""),
        (True, "postgresql+psycopg://restricted:never-echo@remote.invalid:5432/isolated"),
    ],
)
async def test_runtime_consent_and_exact_target_before_scheduler(tmp_path, monkeypatch, live, url):
    plan = runtime.ProcessingPlan.model_validate(payload(True))
    monkeypatch.setenv("A_PIPELINE_DATABASE_URL", url)
    monkeypatch.setattr(runtime, "ProcessingScheduler", forbidden)
    with pytest.raises((PermissionError, ValueError)):
        await runtime.run_service(
            plan, workspace=tmp_path, live=live, write_local=True, duration_seconds=60
        )


async def test_runtime_dispatch_is_bounded_and_lifetime_is_not_success(tmp_path, monkeypatch):
    path, digest = config(tmp_path, payload(True))
    plan = runtime.load_plan(path, workspace=tmp_path, sha256=digest)
    monkeypatch.setenv(
        "A_PIPELINE_DATABASE_URL", "postgresql+psycopg://restricted:secret@localhost:5432/isolated"
    )
    calls = []

    class Scheduler:
        def __init__(self, workspace, schedules, *, live, write_local):
            assert live and write_local and workspace == tmp_path
            assert schedules == plan.schedules

        async def serve(self, *, duration_seconds):
            calls.append(duration_seconds)

    monkeypatch.setattr(runtime, "ProcessingScheduler", Scheduler)
    assert (
        await runtime.run_service(
            plan, workspace=tmp_path, live=True, write_local=True, duration_seconds=60
        )
        == 124
    )
    assert calls == [60]
    with pytest.raises(ValueError):
        await runtime.run_service(
            plan, workspace=tmp_path, live=True, write_local=True, duration_seconds=86401
        )


def test_serve_cli_dispatch_and_uncertain_exit(tmp_path, monkeypatch, capsys):
    path, digest = config(tmp_path, payload(True))
    monkeypatch.chdir(tmp_path)

    async def service(plan, **kwargs):
        assert plan.schedules[0].enabled
        assert kwargs == {
            "workspace": tmp_path,
            "live": True,
            "write_local": True,
            "duration_seconds": 60,
        }
        return 124

    monkeypatch.setattr(runtime, "run_service", service)
    assert (
        runtime.main(
            [
                "--serve",
                "--plan",
                str(path),
                "--plan-sha256",
                digest,
                "--live",
                "--write-local",
                "--duration-seconds",
                "60",
            ]
        )
        == 124
    )
    assert json.loads(capsys.readouterr().out)["outcome"] == "UNCONFIRMED"


async def test_disabled_plan_cannot_start(tmp_path, monkeypatch):
    monkeypatch.setattr(runtime, "ProcessingScheduler", forbidden)
    with pytest.raises(ValueError, match="no enabled"):
        await runtime.run_service(
            runtime.ProcessingPlan.model_validate(payload()),
            workspace=tmp_path,
            live=True,
            write_local=True,
            duration_seconds=60,
        )
