import json

import pytest

from pipeline.quarantine_review_cli import main


def test_default_and_check_do_not_connect(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "pipeline.quarantine_review_cli.create_engine", lambda *_a, **_k: pytest.fail("connected")
    )
    assert main(["--check"]) == 0
    assert json.loads(capsys.readouterr().out)["database_written"] is False
    assert not (tmp_path / "data").exists()
    with pytest.raises(SystemExit) as exc:
        main([])
    assert exc.value.code == 2
