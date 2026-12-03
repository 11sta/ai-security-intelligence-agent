"""Pinned C source fingerprints, not copied/reinvented ORM or credentials."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

C_COMMIT = "d4a6d1313534b1ac32e1a6e5340d5e9c0a0b0ed1"
C_MANIFEST_SHA256 = "e785b2e2972eb5487dcfb39c4c4ad67be5a3721a02a6840171feebe99a67b3fd"
C_SHARED_HASHES = {
    "__init__.py": "862064201038639060e044e45db4c9a747a988b965f9dec29dffdcf31411623e",
    "db.py": "4fd156e72e2053be67ad41516572267314acbe7cba528531c40ca91fea1735a3",
    "models.py": "c825e1157b6e50c4c4d06d3892e07dca95c1e66da31f996e3a36c08cf5535294",
    "enums.py": "ab1f91e08f62bc2d452ad84f4e1cf2821aef47cfcd5655ba83a6c0e1289f04ef",
}


def verify_shared(path: Path) -> None:
    for filename, expected in C_SHARED_HASHES.items():
        file = path / filename
        if file.is_symlink():
            raise ValueError("C contract source must not be a symlink")
        with file.open("rb") as stream:
            content = stream.read(65537)
        if len(content) > 65536 or hashlib.sha256(content).hexdigest() != expected:
            raise ValueError("C contract source differs from the reviewed commit")


def verify_release_snapshot(path: Path) -> None:
    """A sealed source fixture replaces the former external temporary Git checkout."""
    manifest_path = path / "manifest.json"
    if manifest_path.is_symlink():
        raise ValueError("C release manifest must not be a symlink")
    content = manifest_path.read_bytes()
    if len(content) > 65536 or hashlib.sha256(content).hexdigest() != C_MANIFEST_SHA256:
        raise ValueError("C release manifest differs from the sealed snapshot")
    manifest = json.loads(content)
    if manifest["commit"] != C_COMMIT:
        raise ValueError("C release commit differs")
    expected = manifest["files"]
    actual = {
        file.relative_to(path).as_posix()
        for file in path.rglob("*")
        if file.is_file() and "__pycache__" not in file.parts and file != manifest_path
    }
    if actual != set(expected):
        raise ValueError("C release source inventory differs")
    for relative, digest in expected.items():
        file = path / relative
        if file.is_symlink() or any(parent.is_symlink() for parent in file.parents):
            raise ValueError("C release source must not be a symlink")
        data = file.read_bytes()
        if len(data) > 1000000 or hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("C release source differs from the sealed snapshot")
    verify_shared(path / "shared")
