"""Raw evidence persistence.

Raw bytes are written to disk *before* any parser runs, because the records that
fail to parse are exactly the ones whose original content must be preserved for
replay and debugging. The store is content-addressed by SHA-256 and keeps the raw
payload immutable once written.
"""

import hashlib
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path


@dataclass(frozen=True)
class RawObjectRef:
    uri: str
    sha256: str
    size: int
    content_type: str


class RawEvidenceIntegrityError(ValueError):
    """Retain a damaged object for diagnosis; never overwrite it or claim success."""


class RawEvidenceStore:
    """Filesystem-backed raw evidence store, content-addressed by SHA-256."""

    def __init__(self, root: str | Path = "data/raw") -> None:
        self.root = Path(root)

    def _object_path(self, source_code: str, native_id: str, sha256: str) -> Path:
        for component in (source_code, native_id):
            if (
                not component
                or component in {".", ".."}
                or any(character in component for character in ("/", "\\", ":", "\x00"))
            ):
                raise ValueError("raw source and native ID must be safe path components")
        # Layout: raw/<source>/<YYYY>/<MM>/<native_id>/<sha256>.<ext>
        now = datetime.now(UTC)
        return self.root / source_code / f"{now.year:04d}" / f"{now.month:02d}" / native_id / f"{sha256}.json"

    def put(
        self,
        *,
        source_code: str,
        native_id: str,
        content: bytes,
        content_type: str,
    ) -> RawObjectRef:
        digest = hashlib.sha256(content).hexdigest()
        path = self._object_path(source_code, native_id, digest)
        ref = RawObjectRef(
            uri=str(path),
            sha256=digest,
            size=len(content),
            content_type=content_type,
        )
        self._checked_path(ref)
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            # Exclusive creation prevents competing callers from truncating an
            # existing object. This is not a crash-atomic write: a partial file
            # after interruption is retained and explicitly rejected on reuse.
            with path.open("xb") as stream:
                stream.write(content)
        except FileExistsError:
            self.get(ref)  # Existing filename/hash is not proof of intact bytes.
        return ref

    def _checked_path(self, ref: RawObjectRef) -> Path:
        path = Path(ref.uri)
        if (
            ref.size < 0
            or re.fullmatch(r"[0-9a-f]{64}", ref.sha256) is None
            or path.is_symlink()
            or not path.resolve().is_relative_to(self.root.resolve())
        ):
            raise RawEvidenceIntegrityError("invalid raw reference or path outside store")
        return path

    def get(self, ref: RawObjectRef) -> bytes:
        path = self._checked_path(ref)
        with path.open("rb") as stream:
            content = stream.read(ref.size + 1)
        if len(content) != ref.size or hashlib.sha256(content).hexdigest() != ref.sha256:
            raise RawEvidenceIntegrityError("raw object size/SHA256 mismatch; evidence retained")
        return content
