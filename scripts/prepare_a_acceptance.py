"""Create a disposable build context with the single integrated pipeline source."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def prepare_context() -> Path:
    source = ROOT / "validation/a_service"
    pipeline = ROOT / "pipeline"
    for directory in (source, pipeline):
        if any(path.is_symlink() for path in directory.rglob("*")):
            raise ValueError("acceptance source symlinks are not allowed")
    stage = ROOT / "data/test-tmp" / ("a-build-" + uuid.uuid4().hex)
    stage.parent.mkdir(parents=True, exist_ok=True)
    ignored = shutil.ignore_patterns(
        "data",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".env*",
        ".git",
        ".venv*",
        "secrets",
        "*.credential.xml",
        "*.dump",
        "*.zip",
        "*.tar",
        "*.csv",
        "*.pyc",
        "%SystemDrive%",
    )
    shutil.copytree(source, stage, ignore=ignored)
    shutil.copytree(pipeline, stage / "pipeline", ignore=ignored)
    shutil.copyfile(ROOT / "validation/Dockerfile.a-offline", stage / "Dockerfile.offline")
    files = {
        path.relative_to(stage).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(stage.rglob("*"))
        if path.is_file()
    }
    (stage / "source-manifest.json").write_text(json.dumps(files, indent=2), encoding="utf-8")
    return stage


def main() -> int:
    argparse.ArgumentParser(description=__doc__).parse_args()
    print(prepare_context())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
