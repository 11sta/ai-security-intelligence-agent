"""Install Docker's dependency-only layer from the single project manifest.

No project code or dev extras are installed here. The later source layer installs
the local wheel without fetching dependencies/build isolation again. Never called
by the application, API, collectors or acceptance fixtures.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import tomllib
from pathlib import Path


def dependency_specs(manifest: Path, *, extra: str = "") -> list[str]:
    with manifest.open("rb") as stream:
        config = tomllib.load(stream)
    build = config["build-system"]["requires"]
    runtime = config["project"]["dependencies"]
    if extra not in {"", "c-runtime"}:
        raise ValueError("only the reviewed c-runtime extra is allowed")
    additional = config["project"]["optional-dependencies"][extra] if extra else []
    for group in (build, runtime, *([additional] if extra else [])):
        if not isinstance(group, list) or not group:
            raise ValueError("build/runtime dependencies must be nonempty lists")
        if any(
            not isinstance(spec, str) or not spec.strip() or spec.strip().startswith("-")
            for spec in group
        ):
            raise ValueError("invalid dependency spec; pip options are not dependencies")
    # wheel is a build tool, not a second copy of the project's runtime list.
    return [*build, "wheel>=0.45,<1", *runtime, *additional]


def install(manifest: Path, *, extra: str = "") -> int:
    specs = dependency_specs(manifest, extra=extra)
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            "--timeout",
            "20",
            "--retries",
            "0",
            *specs,
        ],
        check=False,
        timeout=420,
    )
    return result.returncode


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--extra", choices=["", "c-runtime"], default="")
    args = parser.parse_args()
    raise SystemExit(install(Path("pyproject.toml"), extra=args.extra))
