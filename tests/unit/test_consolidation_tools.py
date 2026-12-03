"""Consolidation routing guards; no subprocess, database or network is started."""

import json
import subprocess
from pathlib import Path

import pytest

from scripts import check_a_validation as runner


def test_a_runner_uses_short_local_paths_and_does_not_forward_credentials(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "ROOT", tmp_path)
    monkeypatch.setattr(runner, "SERVICE", tmp_path / "validation/a_service")
    monkeypatch.setenv("DATABASE_URL", "do-not-forward")
    monkeypatch.setenv("SERVICE_API_KEY", "do-not-forward")
    monkeypatch.setenv("A_PIPELINE_DATABASE_URL", "do-not-forward")
    monkeypatch.setenv("ProgramData", str(tmp_path / "system-program-data"))
    calls = []

    def completed(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, b"ok", b"")

    monkeypatch.setattr(runner.subprocess, "run", completed)
    report = runner.run_validation()
    command, options = calls[0]
    evidence = Path(report["evidence"])
    assert evidence.parent == tmp_path / "data/test-tmp"
    assert len(evidence.name) == 14
    assert options["cwd"] == runner.SERVICE
    assert options["env"]["DATABASE_URL"] == "sqlite://"
    assert "SERVICE_API_KEY" not in options["env"]
    assert "A_PIPELINE_DATABASE_URL" not in options["env"]
    assert options["env"]["ProgramData"] == str(tmp_path / "system-program-data")
    assert command[1:5] == ["-m", "pytest", "-q", "-s"]
    assert json.loads((evidence / "result.json").read_text())["exit_code"] == 0


@pytest.mark.parametrize("outcome", ["failure", "timeout"])
def test_a_runner_retains_failure_and_never_retries(tmp_path, monkeypatch, outcome):
    monkeypatch.setattr(runner, "ROOT", tmp_path)
    calls = []

    def failed(command, **kwargs):
        calls.append(command)
        if outcome == "timeout":
            raise subprocess.TimeoutExpired(command, 1, output=b"partial", stderr=b"stopped")
        return subprocess.CompletedProcess(command, 1, b"failed", b"reason")

    monkeypatch.setattr(runner.subprocess, "run", failed)
    with pytest.raises(RuntimeError):
        runner.run_validation(timeout=1)
    assert len(calls) == 1
    reports = list((tmp_path / "data/test-tmp").glob("*/result.json"))
    assert len(reports) == 1
    result = json.loads(reports[0].read_text())
    assert result["status"] == ("timeout" if outcome == "timeout" else "failed")
    assert (reports[0].parent / "stdout.txt").is_file()
    assert (reports[0].parent / "stderr.txt").is_file()


@pytest.mark.parametrize("container", [False, True])
@pytest.mark.parametrize("timeout", [-1, 0, 901])
def test_a_runner_refuses_unbounded_timeouts(monkeypatch, timeout, container):
    # Both modes keep the explicitly approved 900-second bound.
    monkeypatch.setenv("RUN_CONTAINER_E2E", "1" if container else "0")

    def forbidden(*args, **kwargs):
        raise AssertionError("invalid budget started a subprocess")

    monkeypatch.setattr(runner.subprocess, "run", forbidden)
    with pytest.raises(ValueError):
        runner.run_validation(timeout=timeout)


def test_container_opt_in_raises_the_bound_but_never_unbounds_it(monkeypatch):
    monkeypatch.delenv("RUN_CONTAINER_E2E", raising=False)
    assert runner.timeout_limit() == 900
    with pytest.raises(ValueError):
        runner.run_validation(timeout=901)
    monkeypatch.setenv("RUN_CONTAINER_E2E", "1")
    assert runner.timeout_limit() == 900
    with pytest.raises(ValueError):
        runner.run_validation(timeout=901)
    # Opting out must not lose the approved bound or make it unlimited.
    monkeypatch.delenv("RUN_CONTAINER_E2E", raising=False)
    assert runner.timeout_limit() == 900


@pytest.mark.parametrize("container", [False, True])
@pytest.mark.parametrize("budget", [1, 361, 900, None])
def test_approved_budgets_are_forwarded_without_real_test_execution(tmp_path, monkeypatch, container, budget):
    monkeypatch.setattr(runner, "ROOT", tmp_path)
    monkeypatch.setenv("RUN_CONTAINER_E2E", "1" if container else "0")
    calls = []

    def completed(command, **kwargs):
        calls.append(kwargs["timeout"])
        return subprocess.CompletedProcess(command, 0, b"synthetic", b"")

    monkeypatch.setattr(runner.subprocess, "run", completed)
    report = runner.run_validation(timeout=budget)
    assert calls == [900 if budget is None else budget]
    assert report["timeout_seconds"] == calls[0] and report["timeout_limit"] == 900
