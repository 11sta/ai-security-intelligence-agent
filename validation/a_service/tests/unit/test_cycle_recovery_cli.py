import json

import pytest

from pipeline.cycle_recovery_cli import main


def test_default_and_check_never_create_files_or_connect(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "pipeline.cycle_recovery_cli.create_engine", lambda *_a, **_k: pytest.fail("connected")
    )
    assert main(["--check"]) == 0
    assert not json.loads(capsys.readouterr().out)["lease_released"]
    with pytest.raises(SystemExit) as exc:
        main([])
    assert exc.value.code == 2 and not (tmp_path / "data").exists()


def test_missing_operator_permit_fails_before_connect_and_redacts(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(
        "A_PIPELINE_DATABASE_URL", "postgresql+psycopg://a:secret@remote.invalid:5432/db"
    )
    monkeypatch.setattr(
        "pipeline.cycle_recovery_cli.create_engine", lambda *_a, **_k: pytest.fail("connected")
    )
    assert (
        main(
            [
                "--release-local",
                "--source",
                "source",
                "--batch",
                "one",
                "--database",
                "db",
                "--role",
                "a",
                "--raw-root",
                "data/raw",
                "--permit",
                "cycle-recovery/missing.json",
                "--permit-sha256",
                "a" * 64,
            ]
        )
        == 1
    )
    output = capsys.readouterr().out
    assert "secret" not in output and "remote.invalid" not in output
    assert not (tmp_path / "data").exists()
