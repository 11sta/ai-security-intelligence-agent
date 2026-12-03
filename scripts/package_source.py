"""Package current source with hashes; never export local evidence or databases."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import zipfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
DIRECTORIES = frozenset(
    {"app", "shared", "pipeline", "web", "scripts", "configs", "tests", "validation", "docs", "deploy"}
)
ROOT_FILES = frozenset(
    {
        "AGENTS.md",
        "README.md",
        "Dockerfile",
        "docker-compose.yml",
        ".dockerignore",
        ".gitignore",
        ".env.example",
        "pyproject.toml",
        "requirements.txt",
        "requirements.linux-py312.txt",
        ".streamlit/config.toml",
    }
)
DEMO_FILES = frozenset({"data/assets.csv", "data/golden_qa.jsonl"})
OMIT_PARTS = frozenset(
    {
        ".git",
        ".env",
        ".venv",
        ".venv311",
        ".tools",
        ".tmp",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        "secrets",
        "node_modules",
        "data",
        "%SystemDrive%",
    }
)
OMIT_SUFFIXES = frozenset(
    {
        ".pyc",
        ".pyo",
        ".log",
        ".dump",
        ".tar",
        ".gz",
        ".zip",
        ".xlsx",
        ".xls",
        ".doc",
        ".docx",
        ".pdf",
        ".pem",
        ".key",
        ".sqlite",
        ".db",
    }
)
MANIFEST = "SOURCE_MANIFEST.json"
MAX_FILE = 128 * 1024 * 1024
MAX_TOTAL = 512 * 1024 * 1024


def allowed(relative: str) -> bool:
    path = PurePosixPath(relative)
    if (
        "\\" in relative
        or path.is_absolute()
        or ".." in path.parts
        or ":" in relative
        or path.as_posix() != relative
    ):
        return False
    if relative in DEMO_FILES:
        return True
    if relative in ROOT_FILES:
        return True
    if not path.parts or path.parts[0] not in DIRECTORIES:
        return False
    if any(part in OMIT_PARTS or part.startswith(".env") and part != ".env.example" for part in path.parts):
        return False
    if path.suffix.lower() in OMIT_SUFFIXES or "credential" in path.name.lower():
        return False
    # These are retained local human/candidate inputs, not source fixtures.
    return not ("docs" in path.parts and path.suffix.lower() in {".csv", ".jsonl"})


def git(root: Path, *arguments: str) -> bytes:
    return subprocess.run(
        ["git", "-C", str(root), *arguments],
        check=True,
        capture_output=True,
        timeout=15,
    ).stdout


def source_files(root: Path) -> dict[str, bytes]:
    root = root.resolve()
    candidates = git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    result: dict[str, bytes] = {}
    total = 0
    for relative in sorted(set(candidates.decode("utf-8").split("\0")) - {""}):
        if not allowed(relative):
            continue
        path = root / relative
        if not path.exists():
            continue  # A working-tree deletion is absent from the delivered snapshot.
        if any(
            p.is_symlink() or getattr(p, "is_junction", lambda: False)()
            for p in (path, *path.parents)
            if p != root and p.is_relative_to(root)
        ):
            raise ValueError("source links are forbidden")
        if not path.resolve().is_relative_to(root) or not path.is_file():
            raise ValueError("source must be a regular file inside the repository")
        if path.stat().st_size > MAX_FILE:
            raise ValueError("source file exceeds byte budget")
        content = path.read_bytes()
        if relative in DEMO_FILES:
            baseline = git(root, "show", f"HEAD:{relative}")
            if content.replace(b"\r\n", b"\n") != baseline.replace(b"\r\n", b"\n"):
                raise ValueError("modified demo data must not be exported as a source fixture")
        total += len(content)
        if len(content) > MAX_FILE or total > MAX_TOTAL:
            raise ValueError("source snapshot exceeds byte budget")
        result[relative] = content
    for required in ("app/main.py", "pipeline/delivery.py", "web/streamlit_app.py", "shared/models.py"):
        if required not in result:
            raise ValueError("incomplete project source")
    return result


def pack(root: Path, output: Path) -> dict:
    root = root.resolve()
    output = output.absolute()
    if output.suffix != ".zip" or not output.resolve().is_relative_to(root / "dist"):
        raise ValueError("new source archive must be inside repository dist")
    files = source_files(root)
    hashes = {name: hashlib.sha256(content).hexdigest() for name, content in files.items()}
    encoded = json.dumps(hashes, sort_keys=True, separators=(",", ":")).encode()
    manifest = {
        "schema": "project-source-v1",
        "git_head": git(root, "rev-parse", "HEAD").decode().strip(),
        "working_tree_dirty": bool(git(root, "status", "--porcelain")),
        "source_sha256": hashlib.sha256(encoded).hexdigest(),
        "files": hashes,
        "data_policy": "No local evidence, .env, database or human review input. Two tracked demo fixtures only.",
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
        archive.writestr(MANIFEST, json.dumps(manifest, ensure_ascii=False, indent=2).encode())
    result = verify(output)
    result["archive_sha256"] = hashlib.sha256(output.read_bytes()).hexdigest()
    result["archive"] = str(output)
    return result


def verify(archive_path: Path) -> dict:
    with zipfile.ZipFile(archive_path) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)) or MANIFEST not in names:
            raise ValueError("duplicate entries or missing source manifest")
        if any(not allowed(name) for name in names if name != MANIFEST):
            raise ValueError("archive contains a prohibited source path")
        if sum(info.file_size for info in archive.infolist()) > MAX_TOTAL:
            raise ValueError("archive exceeds byte budget")
        if any(info.file_size > MAX_FILE for info in archive.infolist()):
            raise ValueError("archive member exceeds byte budget")
        if archive.getinfo(MANIFEST).file_size > 4 * 1024 * 1024:
            raise ValueError("manifest exceeds byte budget")
        manifest = json.loads(archive.read(MANIFEST))
        hashes = manifest["files"]
        if manifest["schema"] != "project-source-v1" or set(names) != set(hashes) | {MANIFEST}:
            raise ValueError("archive and source manifest differ")
        encoded = json.dumps(hashes, sort_keys=True, separators=(",", ":")).encode()
        if hashlib.sha256(encoded).hexdigest() != manifest["source_sha256"]:
            raise ValueError("source fingerprint differs")
        for name, digest in hashes.items():
            if hashlib.sha256(archive.read(name)).hexdigest() != digest:
                raise ValueError("source member hash differs")
    return {"status": "SOURCE_VERIFIED", "files": len(hashes), "source_sha256": manifest["source_sha256"]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--output", type=Path)
    mode.add_argument("--verify", type=Path)
    args = parser.parse_args(argv)
    if args.verify:
        result = verify(args.verify)
    elif args.output:
        result = pack(ROOT, args.output)
    else:
        result = {"status": "CHECK_ONLY", "files": len(source_files(ROOT)), "archive_created": False}
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
