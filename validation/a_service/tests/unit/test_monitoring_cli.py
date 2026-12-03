import json

import pytest

from pipeline.monitoring_cli import main


def test_default_and_check_do_not_connect_or_write(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "pipeline.monitoring_cli.create_engine", lambda *_a, **_k: pytest.fail("DB connected")
    )
    assert main(["--check"]) == 0
    assert json.loads(capsys.readouterr().out)["database_written"] is False
    assert not (tmp_path / "data").exists()
    with pytest.raises(SystemExit) as exc:
        main([])
    assert exc.value.code == 2


@pytest.mark.parametrize("alerts", [False, True])
def test_invalid_target_does_not_echo_credentials(tmp_path, monkeypatch, capsys, alerts):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(
        "A_PIPELINE_DATABASE_URL",
        "postgresql+psycopg://restricted:secret-password@remote.invalid:5432/db",
    )
    monkeypatch.setattr(
        "pipeline.monitoring_cli.create_engine", lambda *_a, **_k: pytest.fail("DB connected")
    )
    args = ["--inspect-local", "--source", "x", "--database", "db", "--role", "restricted"]
    assert main(args + (["--alerts-preview"] if alerts else [])) == 1
    output = capsys.readouterr().out
    assert "secret-password" not in output and "remote.invalid" not in output
    assert json.loads(output)["error_type"] == "ValueError"


@pytest.mark.parametrize("args", [["--alerts-preview"], ["--check", "--alerts-preview"]])
def test_alert_preview_requires_explicit_read_target(args, monkeypatch):
    monkeypatch.setattr(
        "pipeline.monitoring_cli.create_engine", lambda *_a, **_k: pytest.fail("DB connected")
    )
    with pytest.raises(SystemExit) as exc:
        main(args)
    assert exc.value.code == 2
