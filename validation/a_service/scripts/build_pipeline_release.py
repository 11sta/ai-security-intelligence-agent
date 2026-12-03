"""Build offline wheels from reviewed code only, without modifying the checkout.

The receiver wheel owns pipeline implementation files, but leaves the receiver's
pipeline/__init__.py to C. Alone it works as a namespace package. A's full wheel
retains app compatibility aliases and is only for an A environment.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from pathlib import Path

from validation_paths import PROJECT_ROOT, pipeline_root

ROOT = Path(__file__).resolve().parents[1]


def _copy_code(source: Path, target: Path, *, omit_root_init: bool = False) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for path in sorted(source.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        if path.is_symlink() or any(parent.is_symlink() for parent in path.parents):
            raise ValueError("release sources must not contain symlinks")
        relative = path.relative_to(source)
        if omit_root_init and relative == Path("__init__.py"):
            continue
        content = path.read_bytes()
        if len(content) > 1_000_000:
            raise ValueError("source exceeds release file budget")
        destination = target / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(content)
        hashes[(Path(source.name) / relative).as_posix()] = hashlib.sha256(content).hexdigest()
    return hashes


def build_release(workspace: Path, *, kind: str = "pipeline", root: Path = ROOT) -> Path:
    """Create a new staging directory and wheel; never overwrite an existing run."""
    if kind not in {"pipeline", "a"}:
        raise ValueError("release kind must be pipeline or a")
    workspace = workspace.resolve()
    allowed = (PROJECT_ROOT / "data/test-tmp").resolve()
    if workspace == allowed or not workspace.is_relative_to(allowed):
        raise ValueError("release workspace must be a new child of data/test-tmp")
    workspace.mkdir(parents=True, exist_ok=False)
    stage = workspace / "source"
    stage.mkdir()
    config = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    files = _copy_code(pipeline_root(), stage / "pipeline", omit_root_init=kind == "pipeline")
    if kind == "a":
        files.update(_copy_code(root / "app", stage / "app"))
        shutil.copyfile(root / "pyproject.toml", stage / "pyproject.toml")
    else:
        project = config["project"]
        # Runtime/extra declarations have one source. Dependency installation and
        # receiving-environment compatibility are separate acceptance steps.
        manifest = (
            "[build-system]\nrequires = "
            + json.dumps(config["build-system"]["requires"])
            + '\nbuild-backend = "setuptools.build_meta"\n\n[project]\n'
            + 'name = "ai-security-pipeline"\nversion = '
            + json.dumps(project["version"])
            + "\nrequires-python = "
            + json.dumps(project["requires-python"])
            + "\ndependencies = "
            + json.dumps(project["dependencies"])
            + "\n\n[project.optional-dependencies]\n"
            + "c-runtime = "
            + json.dumps(project["optional-dependencies"]["c-runtime"])
            + '\n\n[tool.setuptools.packages.find]\ninclude = ["pipeline*"]\n'
            + "namespaces = true\n"
        )
        (stage / "pyproject.toml").write_text(manifest, encoding="utf-8")
    command = [
        sys.executable,
        "-m",
        "pip",
        "wheel",
        "--disable-pip-version-check",
        "--no-index",
        "--no-deps",
        "--no-build-isolation",
        "--wheel-dir",
        str(workspace / "dist"),
        str(stage),
    ]
    # Windows wheel-cache paths add many components; keep the temp root short.
    # Retain it as evidence even on failure, rather than retrying/cleaning silently.
    temporary = Path(tempfile.mkdtemp(prefix="wb-", dir=allowed))
    build_env = os.environ.copy()
    build_env.update(TEMP=str(temporary), TMP=str(temporary), TMPDIR=str(temporary))
    result = subprocess.run(command, env=build_env, capture_output=True, timeout=60, check=False)
    (workspace / "build.stdout").write_bytes(result.stdout)
    (workspace / "build.stderr").write_bytes(result.stderr)
    if result.returncode:
        raise RuntimeError(f"offline wheel build exit={result.returncode}; evidence at {workspace}")
    wheels = list((workspace / "dist").glob("*.whl"))
    if len(wheels) != 1:
        raise ValueError("expected exactly one release wheel")
    wheel = wheels[0]
    with zipfile.ZipFile(wheel) as archive:
        entries = sorted(archive.namelist())
        python_files = {name for name in entries if name.endswith(".py")}
        if python_files != set(files):
            raise ValueError("wheel code inventory differs from staged sources")
        for name, expected in files.items():
            if hashlib.sha256(archive.read(name)).hexdigest() != expected:
                raise ValueError("wheel code differs from staged source")
        if kind == "pipeline" and (
            "pipeline/__init__.py" in entries
            or any(name.startswith(("app/", "shared/")) for name in entries)
        ):
            raise ValueError("receiver wheel must not own C package files")
    evidence = {
        "kind": kind,
        "command": command,
        "exit_code": result.returncode,
        "wheel": str(wheel),
        "wheel_sha256": hashlib.sha256(wheel.read_bytes()).hexdigest(),
        "manifest_sha256": hashlib.sha256((root / "pyproject.toml").read_bytes()).hexdigest(),
        "source_files": files,
        "wheel_files": entries,
        "dependencies": config["project"]["dependencies"],
        "python": sys.version,
        "build_temporary": str(temporary),
    }
    (workspace / "manifest.json").write_text(
        json.dumps(evidence, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return wheel


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--kind", choices=["pipeline", "a"], default="pipeline")
    args = parser.parse_args()
    print(build_release(args.workspace, kind=args.kind))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
