"""Immutable local evidence and receipts; no SQL or business cursor side effects."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any


class EvidenceStore:
    """Exclusive creation, bounded reads and hash checks, not crash-atomic writes.

    A partial write is retained and rejected on reuse. The directory must be
    service-owned; path checks cannot protect against a hostile local filesystem
    administrator changing symlinks between checking and opening.
    """

    def __init__(self, workspace: Path) -> None:
        self.workspace = workspace.resolve()
        self.raw_root = self.workspace / "data/raw/pipeline"
        self.review_root = self.workspace / "data/pipeline-review"
        for root in (self.raw_root, self.review_root):
            if not root.resolve().is_relative_to(self.workspace):
                raise ValueError("evidence root escapes workspace")

    def _path(self, root: Path, relative: str) -> Path:
        # Relative filenames are generated here or read from a bounded receipt;
        # forbid Windows devices, alternate data streams and traversal everywhere.
        parts = relative.split("/")
        if any(
            re.fullmatch(r"[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)*", part) is None
            or part.split(".")[0].upper() in {"CON", "PRN", "AUX", "NUL"}
            or re.fullmatch(r"(?:COM|LPT)[1-9]", part.split(".")[0], re.IGNORECASE)
            for part in parts
        ):
            raise ValueError("unsafe evidence path component")
        target = root.joinpath(*parts)
        if (
            not root.resolve().is_relative_to(self.workspace)
            or not target.resolve().is_relative_to(root.resolve())
            or target.is_symlink()
        ):
            raise ValueError("evidence path escapes root")
        return target

    def write_new(self, relative: str, content: bytes) -> Path:
        if len(content) > 64_000_000:
            raise ValueError("review output exceeds budget")
        path = self._path(self.review_root, relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(content)
        return path

    def write_json(self, relative: str, payload: dict[str, Any]) -> Path:
        return self.write_new(
            relative,
            json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False).encode(),
        )

    def put_raw(self, content: bytes) -> tuple[str, str]:
        if len(content) > 64_000_000:
            raise ValueError("raw exceeds byte budget")
        digest = hashlib.sha256(content).hexdigest()
        relative = f"{digest[:2]}/{digest}.bin"
        path = self._path(self.raw_root, relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with path.open("xb") as stream:
                stream.write(content)
        except FileExistsError as exc:
            if self.read_raw(relative, digest) != content:
                raise ValueError("existing evidence differs; retained, never overwritten") from exc
        return relative, digest

    def read_raw(self, relative: str, expected_hash: str) -> bytes:
        if re.fullmatch(r"[0-9a-f]{64}", expected_hash) is None:
            raise ValueError("invalid evidence hash")
        with self._path(self.raw_root, relative).open("rb") as stream:
            content = stream.read(64_000_001)
        if len(content) > 64_000_000 or hashlib.sha256(content).hexdigest() != expected_hash:
            raise ValueError("raw evidence hash mismatch; object retained")
        return content

    def read_review(self, relative: str, expected_hash: str) -> bytes:
        if re.fullmatch(r"[0-9a-f]{64}", expected_hash) is None:
            raise ValueError("invalid review hash")
        with self._path(self.review_root, relative).open("rb") as stream:
            content = stream.read(2_000_001)
        if len(content) > 2_000_000 or hashlib.sha256(content).hexdigest() != expected_hash:
            raise ValueError("review hash mismatch")
        return content
