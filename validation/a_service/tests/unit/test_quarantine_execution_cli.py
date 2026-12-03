import json

import pytest

from pipeline.quarantine_execution_cli import main


def test_check_and_default_never_connect_or_create_files(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "pipeline.quarantine_execution_cli.create_engine",
        lambda *_a, **_k: pytest.fail("connected"),
    )
    assert main(["--check"]) == 0
    assert json.loads(capsys.readouterr().out)["database_written"] is False
    assert not (tmp_path / "data").exists()
    with pytest.raises(SystemExit) as exc:
        main([])
    assert exc.value.code == 2
