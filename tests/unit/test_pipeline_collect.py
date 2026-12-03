import pytest

from pipeline.collect import checked_source_fact, local_directory, main, validate_target
from pipeline.ingest import SourceFact


def test_check_has_no_database_or_network_effect(monkeypatch, capsys):
    monkeypatch.setattr("pipeline.collect.create_engine", lambda *_a, **_k: pytest.fail("DB opened"))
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


def test_checked_source_fact_uses_registered_allowlisted_adapter():
    class RegisteredSource:
        code = "cve_project"
        name = "CVE Program"
        adapter = "cve_git"
        config = {"endpoint": "https://github.com/CVEProject/cvelistV5.git"}

    class SourceSession:
        def scalar(self, _statement):
            return RegisteredSource()

    fact = checked_source_fact(SourceSession(), "cve_project")
    assert isinstance(fact, SourceFact)
    assert fact.category == "cve"
    assert fact.base_url == "https://github.com/CVEProject/cvelistV5.git"


@pytest.mark.parametrize(
    ("code", "adapter", "endpoint"),
    [
        ("cve_project", "cve_git", "https://attacker.invalid/repo.git"),
        ("cve_project", "unregistered", "https://github.com/CVEProject/cvelistV5.git"),
        ("other", "cve_git", "https://github.com/CVEProject/cvelistV5.git"),
    ],
)
def test_checked_source_fact_rejects_unknown_or_drifted_profile(code, adapter, endpoint):
    class RegisteredSource:
        name = "source"
        config = {"endpoint": endpoint}

        def __init__(self):
            self.code = code
            self.adapter = adapter

    class SourceSession:
        def scalar(self, _statement):
            return RegisteredSource()

    with pytest.raises(ValueError):
        checked_source_fact(SourceSession(), code)


@pytest.mark.parametrize(
    "extra",
    [
        ["--quality-kev-record-id", "00000000-0000-0000-0000-000000000001"],
        ["--quality-cna-source", "cve_project", "--quality-kev-check-at"],
        ["--quality-kev-record-id", "invalid"],
    ],
)
def test_invalid_kev_cli_options_refuse_before_database(monkeypatch, extra):
    monkeypatch.setattr("pipeline.collect.create_engine", lambda *_a, **_k: pytest.fail("DB opened"))
    with pytest.raises(SystemExit) as exc:
        main(
            [
                "--source",
                "checkpoint_ai_research",
                "--database",
                "local",
                "--role",
                "role",
                "--raw-root",
                "data/raw",
                "--repo-root",
                "data/repos",
                "--live",
                "--write-local",
                "--batch",
                "synthetic",
                *extra,
            ]
        )
    assert exc.value.code == 2


def test_prepare_checked_rejects_document_postprocess_combination_before_database(monkeypatch):
    monkeypatch.setattr("pipeline.collect.create_engine", lambda *_a, **_k: pytest.fail("DB opened"))
    with pytest.raises(SystemExit) as exc:
        main(
            [
                "--source",
                "checkpoint_ai_research",
                "--database",
                "local",
                "--role",
                "role",
                "--raw-root",
                "data/raw",
                "--repo-root",
                "data/repos",
                "--live",
                "--write-local",
                "--batch",
                "synthetic",
                "--prepare-checked",
                "--quality-cna-source",
                "cve_project",
            ]
        )
    assert exc.value.code == 2


@pytest.mark.parametrize("contextual", [False, True])
@pytest.mark.parametrize("contextual_cpe", [False, True])
def test_prepare_checked_cli_composes_the_registered_cycle(monkeypatch, capsys, contextual, contextual_cpe):
    from pathlib import Path

    from pipeline import collect

    input_root = Path.cwd() / "data/test-tmp/a14-checked-cli-unit-input-01"
    raw_root = input_root / "raw"
    repo_root = input_root / "repos"
    raw_root.mkdir(parents=True, exist_ok=True)
    repo_root.mkdir(parents=True, exist_ok=True)
    called = {}

    class FakeEngine:
        def dispose(self):
            called["disposed"] = True

    class FakeSession:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    source_fact = SourceFact(
        id="cve_project",
        name="CVE Program",
        kind="api",
        category="cve",
        base_url="https://github.com/CVEProject/cvelistV5.git",
    )

    async def fake_run_checked_cycle(_session, **kwargs):
        called["kwargs"] = kwargs
        return {
            "state": "CHECKED_JOB_READY",
            "cycle_receipt": "cycles/receipt.json",
            "cycle_receipt_sha256": "a" * 64,
            "checked_job": {"path": "jobs/job.json", "sha256": "b" * 64},
        }

    monkeypatch.setenv("A_PIPELINE_DATABASE_URL", "postgresql+psycopg://a_proc:secret@127.0.0.1:25442/aonly")
    monkeypatch.setattr(collect, "create_engine", lambda *_args, **_kwargs: FakeEngine())
    monkeypatch.setattr(collect, "Session", lambda _engine: FakeSession())
    monkeypatch.setattr(collect, "validate_session", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(collect, "checked_source_fact", lambda *_args: source_fact)
    monkeypatch.setattr(collect, "run_checked_cycle", fake_run_checked_cycle)

    result = collect.main(
        [
            "--source",
            "cve_project",
            "--database",
            "aonly",
            "--role",
            "a_proc",
            "--raw-root",
            str(raw_root),
            "--repo-root",
            str(repo_root),
            "--live",
            "--write-local",
            "--batch",
            "bounded-batch-01",
            "--prepare-checked",
            *(["--cpe-applicability"] if contextual_cpe else []),
            *(
                ["--delivery-cna-source", "cve_project", "--contextual-cvss", "--wake-waiting-kev"]
                if contextual
                else []
            ),
        ]
    )

    assert result == 0
    assert called["disposed"] is True
    assert called["kwargs"]["source_code"] == "cve_project"
    assert called["kwargs"]["batch"] == "bounded-batch-01"
    assert called["kwargs"]["source"] == source_fact
    assert called["kwargs"]["contextual_cvss"] is contextual
    assert called["kwargs"]["contextual_cpe"] is contextual_cpe
    assert called["kwargs"]["live"] is True and called["kwargs"]["write_local"] is True
    assert called["kwargs"]["wake_waiting_kev"] is contextual
    assert called["kwargs"]["delivery_source"] == (source_fact if contextual else None)
    assert '"state": "CHECKED_JOB_READY"' in capsys.readouterr().out
