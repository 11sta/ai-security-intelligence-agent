import pytest

from pipeline.collect import local_directory, main, validate_target


def test_check_has_no_database_or_network_effect(monkeypatch, capsys):
    monkeypatch.setattr(
        "pipeline.collect.create_engine", lambda *_a, **_k: pytest.fail("DB opened")
    )
    assert main(["--check"]) == 0
    assert '"database_written": false' in capsys.readouterr().out
    with pytest.raises(SystemExit) as exc:
        main([])
    assert exc.value.code == 2


@pytest.mark.parametrize(
    "url",
    [
        "postgresql+psycopg://role:secret@remote.invalid:5432/local",
        "postgresql+psycopg://role:secret@localhost:5432/other",
        "postgresql+psycopg://other:secret@localhost:5432/local",
        "postgresql+psycopg://role:secret@localhost/local",
        "postgresql+psycopg://role:secret@localhost:5432/local?host=remote.invalid",
        "sqlite:///local",
    ],
)
def test_exact_local_target_rejects_overrides(url):
    with pytest.raises(ValueError):
        validate_target(url, "local", "role")


def test_exact_local_target_and_owned_paths(tmp_path):
    validate_target("postgresql+psycopg://role:secret@localhost:5432/local", "local", "role")
    assert local_directory(tmp_path / "data/raw", workspace=tmp_path) == tmp_path / "data/raw"
    with pytest.raises(ValueError):
        local_directory(tmp_path.parent / "outside", workspace=tmp_path)
