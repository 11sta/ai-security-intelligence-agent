from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from app.storage.raw_store import RawEvidenceIntegrityError, RawEvidenceStore, RawObjectRef


def put(store, content=b"original evidence"):
    return store.put(
        source_code="synthetic", native_id="fixture", content=content, content_type="text/plain"
    )


@pytest.mark.parametrize(
    "corrupt", [b"damaged", b"", b"original evidencf", b"original evidence more"]
)
def test_corrupt_existing_object_not_reused_or_overwritten(tmp_path, corrupt):
    store = RawEvidenceStore(tmp_path)
    ref = put(store)
    Path(ref.uri).write_bytes(corrupt)
    with pytest.raises(RawEvidenceIntegrityError):
        put(store)
    assert Path(ref.uri).read_bytes() == corrupt
    with pytest.raises(RawEvidenceIntegrityError):
        store.get(ref)


def test_intact_duplicate_read_and_invalid_reference(tmp_path):
    store = RawEvidenceStore(tmp_path)
    ref = put(store)
    assert put(store) == ref and store.get(ref) == b"original evidence"
    for invalid in (
        RawObjectRef(str(tmp_path.parent / "outside"), ref.sha256, ref.size, ref.content_type),
        RawObjectRef(ref.uri, "invalid", ref.size, ref.content_type),
        RawObjectRef(ref.uri, ref.sha256, -1, ref.content_type),
    ):
        with pytest.raises(RawEvidenceIntegrityError):
            store.get(invalid)


def test_competing_creates_never_truncate_existing_bytes(tmp_path):
    store = RawEvidenceStore(tmp_path)

    def contender(_):
        try:
            return put(store, b"synthetic concurrent evidence" * 1000)
        except RawEvidenceIntegrityError:
            # A reader may encounter the other creator's not-yet-finished file.
            # It fails closed; do not automatically retry or truncate the writer.
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        refs = list(pool.map(contender, range(2)))
    successes = [ref for ref in refs if ref is not None]
    assert successes
    assert all(store.get(ref) == b"synthetic concurrent evidence" * 1000 for ref in successes)
