import json

import pytest

from pipeline.alert_log_cli import main
from pipeline.monitoring_cli import main as monitor


def test_offline_check_query_empty_and_no_created_files(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["--check"]) == 0
    assert json.loads(capsys.readouterr().out)["database_written"] is False
    assert main(["--query"]) == 0
    assert json.loads(capsys.readouterr().out)["items"] == []
    assert main(["--query", "--format", "text"]) == 0
    assert "没有匹配" in capsys.readouterr().out
    assert not (tmp_path / "data").exists()
    with pytest.raises(SystemExit):
        main([])


@pytest.mark.parametrize(
    "args",
    [
        ["--record-alerts"],
        ["--check", "--record-alerts"],
        ["--inspect-local", "--source", "x", "--database", "x", "--role", "x", "--request", "one"],
        ["--inspect-local", "--source", "x", "--database", "x", "--role", "x", "--record-alerts"],
    ],
)
def test_record_requires_explicit_inputs_before_connection(args, monkeypatch):
    monkeypatch.setattr(
        "pipeline.monitoring_cli.create_engine", lambda *_a, **_k: pytest.fail("connected")
    )
    with pytest.raises(SystemExit) as exc:
        monitor(args)
    assert exc.value.code == 2


def test_query_error_only_type(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["--query", "--since", "2026-10-11T00:00:00"]) == 1
    assert json.loads(capsys.readouterr().out) == {"status": "paused", "error_type": "ValueError"}
