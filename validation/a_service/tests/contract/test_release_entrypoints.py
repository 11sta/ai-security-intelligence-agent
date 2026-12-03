from pathlib import Path


def test_migration_checks_use_isolated_release_entrypoint():
    assert not Path("scripts/check_migrations.py").exists()
    assert Path("scripts/check_document_migrations_pg.py").is_file()
    release_tests = Path("tests/e2e/test_container_e2e.py").read_text(encoding="utf-8")
    assert "scripts.check_document_migrations_pg" in release_tests
    api_docs = Path("docs/A_API.md").read_text(encoding="utf-8")
    assert "Scripts\\python.exe scripts\\check_migrations.py" not in api_docs
    assert "RUN_CONTAINER_E2E='1'" in api_docs


def test_migration_history_survives_cleanup():
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    directory = ScriptDirectory.from_config(Config("alembic.ini"))
    assert directory.get_heads() == ["20261011_0011"]
    assert len(list(directory.walk_revisions())) == 11
