import subprocess
from pathlib import Path

import pytest

from scripts.install_build_dependencies import dependency_specs, install


def test_build_layer_uses_single_manifest_and_excludes_dev_extras():
    import tomllib

    manifest = Path("pyproject.toml")
    config = tomllib.loads(manifest.read_text(encoding="utf-8"))
    assert dependency_specs(manifest) == [
        *config["build-system"]["requires"],
        "wheel>=0.45,<1",
        *config["project"]["dependencies"],
    ]
    assert not any("pytest" in spec or "ruff" in spec for spec in dependency_specs(manifest))


@pytest.mark.parametrize("spec", ['"--trusted-host"', '" --trusted-host"', '""', "42"])
def test_invalid_manifest_does_not_execute_pip(tmp_path, monkeypatch, spec):
    manifest = tmp_path / "pyproject.toml"
    manifest.write_text(
        f'[build-system]\nrequires=["setuptools>=68"]\n[project]\ndependencies=[{spec}]\n',
        encoding="utf-8",
    )

    def must_not_run(*args, **kwargs):
        raise AssertionError("invalid manifest must not launch pip")

    monkeypatch.setattr(subprocess, "run", must_not_run)
    with pytest.raises(ValueError):
        install(manifest)


def test_install_propagates_failure_and_has_no_shell_or_retries(monkeypatch):
    called = []

    def fake_run(command, **kwargs):
        called.append((command, kwargs))
        return subprocess.CompletedProcess(command, 7)

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert install(Path("pyproject.toml")) == 7
    command, kwargs = called[0]
    assert command[1:4] == ["-m", "pip", "install"]
    assert command[command.index("--retries") + 1] == "0"
    assert command[command.index("--timeout") + 1] == "20"
    assert kwargs == {"check": False, "timeout": 420}


def test_docker_dependency_install_precedes_source_and_local_install_is_offline():
    dockerfile = Path("Dockerfile").read_text(encoding="utf-8")
    assert dockerfile.index("RUN python /tmp/install_build_dependencies.py") < dockerfile.index(
        "COPY . ."
    )
    assert "--no-index --no-deps --no-build-isolation ." in dockerfile
    assert "python -m pip check" in dockerfile
    assert "pip install --upgrade pip" not in dockerfile
    assert "USER app" in dockerfile


def test_build_optional_runtime_is_explicit_and_manifest_driven():
    import tomllib

    manifest = Path("pyproject.toml")
    config = tomllib.loads(manifest.read_text(encoding="utf-8"))
    assert dependency_specs(manifest, extra="c-runtime") == [
        *dependency_specs(manifest),
        *config["project"]["optional-dependencies"]["c-runtime"],
    ]
    assert "ARG A_RUNTIME_EXTRA=c-runtime" in Path("Dockerfile").read_text(encoding="utf-8")
    with pytest.raises(ValueError):
        dependency_specs(manifest, extra="dev")


def test_dev_dependencies_cover_asyncio_import_tripwires_without_c_runtime():
    import tomllib

    config = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
    extras = config["project"]["optional-dependencies"]
    assert "sqlalchemy[asyncio]>=2.0,<3" in extras["dev"]
    assert not any(spec.startswith(("asyncpg", "apscheduler")) for spec in extras["dev"])
