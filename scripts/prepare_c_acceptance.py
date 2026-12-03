"""Create a source-only offline C acceptance context, never copy .env or data."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def prepare_context() -> Path:
    stage = ROOT / "data/test-tmp" / ("c-build-" + uuid.uuid4().hex[:12])
    stage.mkdir(parents=True, exist_ok=False)
    source = stage / "source"
    source.mkdir()
    for name in ("app", "shared", "pipeline", "web"):
        directory = ROOT / name
        if any(path.is_symlink() for path in directory.rglob("*")):
            raise ValueError("acceptance source symlinks forbidden")
        shutil.copytree(
            directory,
            source / name,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".env*", "data", ".git", ".pytest_cache"),
        )
    shutil.copyfile(ROOT / "pyproject.toml", source / "pyproject.toml")
    (source / "configs").mkdir()
    shutil.copyfile(ROOT / "configs/ai_products.yaml", source / "configs/ai_products.yaml")
    manifest = {
        path.relative_to(source).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(source.rglob("*"))
        if path.is_file()
    }
    shutil.copyfile(source / "pyproject.toml", stage / "pyproject.toml")
    for origin, target in (
        ("validation/Dockerfile.c-offline", "Dockerfile"),
        ("validation/check_index_window.py", "check_index_window.py"),
        ("validation/probe_c_installation.py", "probe.py"),
    ):
        shutil.copyfile(ROOT / origin, stage / target)
    (stage / "source-manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return stage


def main() -> int:
    argparse.ArgumentParser(description=__doc__).parse_args()
    print(prepare_context())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
