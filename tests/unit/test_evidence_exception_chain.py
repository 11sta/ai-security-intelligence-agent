"""Immutable evidence conflict regression, using only an isolated temp directory."""

import pytest

from pipeline.storage import EvidenceStore


def test_existing_evidence_conflict_preserves_cause_and_original(monkeypatch, tmp_path):
    store = EvidenceStore(tmp_path)
    content = b"synthetic immutable evidence"
    relative, _ = store.put_raw(content)
    path = store.raw_root / relative
    monkeypatch.setattr(store, "read_raw", lambda relative, digest: b"synthetic conflict")

    with pytest.raises(ValueError, match="existing evidence differs") as caught:
        store.put_raw(content)

    assert isinstance(caught.value.__cause__, FileExistsError)
    assert path.read_bytes() == content


def test_same_evidence_reuses_original_reference(tmp_path):
    store = EvidenceStore(tmp_path)
    content = b"synthetic identical evidence"

    assert store.put_raw(content) == store.put_raw(content)
