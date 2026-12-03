"""Release boundaries: retain current code while excluding local data and secrets."""

import json
import zipfile
from pathlib import Path

import pytest
import yaml

from scripts import package_source as package


@pytest.mark.parametrize(
    "name",
    [
        ".env",
        ".env.local",
        "compose.local-test.yml",
        "data/handoff/raw.json",
        "validation/a_service/data/private.csv",
        "validation/a_service/docs/review.csv",
        "app/.env",
        "scripts/secret.credential.xml",
        "docs/review.xlsx",
        "app/../.env",
        "../app/main.py",
        "C:/app/main.py",
        "app\\main.py",
        "/app/main.py",
        "app/./main.py",
        ".streamlit/secrets.toml",
        "validation/a_service/%SystemDrive%/ProgramData/Windows/cache.txt",
    ],
)
def test_local_or_unsafe_input_is_not_distributable(name):
    assert not package.allowed(name)


@pytest.mark.parametrize(
    "name",
    [
        ".streamlit/config.toml",
        ".env.example",
        "validation/a_service/.env.example",
    ],
)
def test_public_startup_templates_are_included(name):
    assert package.allowed(name)


def repository(tmp_path, monkeypatch):
    contents = {
        "app/main.py": b"# current C app\n",
        "pipeline/delivery.py": b"# current A\n",
        "web/streamlit_app.py": b"# web\n",
        "shared/models.py": b"# models\n",
        ".env": b"PRIVATE_KEY=do-not-export",
        "data/raw/live.json": b"real evidence",
        "compose.local-test.yml": b"local config",
        "tests/fixtures/raw.json": b"{}",
    }
    for name, value in contents.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value)

    def git(root, *args):
        if args[0] == "ls-files":
            return "\0".join(contents).encode()
        return b"uncommitted\n" if args[0] == "status" else b"a" * 40

    monkeypatch.setattr(package, "git", git)
    return contents


def test_archive_includes_current_uncommitted_code_and_verifies_all_bytes(tmp_path, monkeypatch):
    contents = repository(tmp_path, monkeypatch)
    output = tmp_path / "dist/source.zip"
    report = package.pack(tmp_path, output)
    assert report["status"] == "SOURCE_VERIFIED"
    with zipfile.ZipFile(output) as archive:
        manifest = json.loads(archive.read(package.MANIFEST))
        assert manifest["working_tree_dirty"] is True
        assert set(archive.namelist()) == {
            "app/main.py",
            "pipeline/delivery.py",
            "shared/models.py",
            "web/streamlit_app.py",
            "tests/fixtures/raw.json",
            package.MANIFEST,
        }
        assert archive.read("pipeline/delivery.py") == contents["pipeline/delivery.py"]
    with pytest.raises(FileExistsError):
        package.pack(tmp_path, output)


def test_corrupt_member_is_rejected_and_no_extraction_occurs(tmp_path, monkeypatch):
    repository(tmp_path, monkeypatch)
    original = tmp_path / "dist/source.zip"
    package.pack(tmp_path, original)
    corrupt = tmp_path / "dist/corrupt.zip"
    with zipfile.ZipFile(original) as source, zipfile.ZipFile(corrupt, "w") as target:
        for name in source.namelist():
            value = b"corrupt" if name == "app/main.py" else source.read(name)
            target.writestr(name, value)
    with pytest.raises(ValueError, match="member hash"):
        package.verify(corrupt)
    assert not (tmp_path / "dist/app").exists()


def test_modified_demo_cannot_be_exported(tmp_path, monkeypatch):
    contents = repository(tmp_path, monkeypatch)
    (tmp_path / "data/assets.csv").write_bytes(b"changed assets")
    original_git = package.git
    monkeypatch.setattr(
        package,
        "git",
        lambda root, *args: (
            ("\0".join([*contents, "data/assets.csv"])).encode()
            if args[0] == "ls-files"
            else b"original"
            if args[0] == "show"
            else original_git(root, *args)
        ),
    )
    with pytest.raises(ValueError, match="modified demo"):
        package.source_files(tmp_path)


def test_output_cannot_escape_dist(tmp_path, monkeypatch):
    repository(tmp_path, monkeypatch)
    with pytest.raises(ValueError, match="inside repository dist"):
        package.pack(tmp_path, tmp_path / "elsewhere.zip")


def test_windows_checkout_newlines_preserve_demo_values(tmp_path, monkeypatch):
    contents = repository(tmp_path, monkeypatch)
    (tmp_path / "data/assets.csv").write_bytes(b"header\r\nexample\r\n")
    original_git = package.git
    monkeypatch.setattr(
        package,
        "git",
        lambda root, *args: (
            ("\0".join([*contents, "data/assets.csv"])).encode()
            if args[0] == "ls-files"
            else b"header\nexample\n"
            if args[0] == "show"
            else original_git(root, *args)
        ),
    )
    assert package.source_files(tmp_path)["data/assets.csv"] == b"header\r\nexample\r\n"


def test_default_only_checks_and_creates_no_output(tmp_path, monkeypatch, capsys):
    repository(tmp_path, monkeypatch)
    monkeypatch.setattr(package, "ROOT", tmp_path)
    assert package.main([]) == 0
    assert json.loads(capsys.readouterr().out)["archive_created"] is False
    assert not (tmp_path / "dist").exists()


def test_compose_passes_existing_model_selection_without_seeding():
    root = Path(__file__).resolve().parents[1]
    config = yaml.safe_load((root / "docker-compose.yml").read_text(encoding="utf-8"))
    services = config["services"]
    for service in ("api", "web"):
        env = services[service]["environment"]
        for name in ("ZHIPU_MODEL", "ZHIPU_BASE_URL", "LLM_CRITIC_MODEL", "RERANK_BACKEND"):
            assert name in env
    assert services["pipeline"]["profiles"] == ["pipeline-manual"]
    assert "seed_demo" not in json.dumps(services)
    assert "healthz" in json.dumps(services["api"]["healthcheck"])
    template = (root / "Dockerfile").read_text()
    assert "COPY data ./data" not in template
    assert "COPY data/assets.csv data/golden_qa.jsonl ./data/" in template
