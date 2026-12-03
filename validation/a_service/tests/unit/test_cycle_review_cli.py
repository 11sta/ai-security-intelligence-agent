import json

import pytest

from pipeline.cycle_review_cli import main


def test_check_and_default_do_not_connect_or_create_evidence(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "pipeline.cycle_review_cli.create_engine", lambda *_a, **_k: pytest.fail("DB connected")
    )
    assert main(["--check"]) == 0
    assert json.loads(capsys.readouterr().out)["database_written"] is False
    assert not (tmp_path / "data").exists()
    with pytest.raises(SystemExit) as exc:
        main([])
    assert exc.value.code == 2


def test_invalid_target_error_does_not_echo_credentials(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(
        "A_PIPELINE_DATABASE_URL",
        "postgresql+psycopg://restricted:never-echo-this@remote.invalid:5432/db",
    )
    monkeypatch.setattr(
        "pipeline.cycle_review_cli.create_engine", lambda *_a, **_k: pytest.fail("DB connected")
    )
    assert (
        main(
            [
                "--inspect-local",
                "--source",
                "synthetic",
                "--batch",
                "one",
                "--database",
                "db",
                "--role",
                "restricted",
                "--raw-root",
                "data/raw",
                "--request",
                "one",
            ]
        )
        == 1
    )
    output = capsys.readouterr().out
    assert "never-echo-this" not in output and "remote.invalid" not in output
    assert json.loads(output)["error_type"] == "ValueError"
