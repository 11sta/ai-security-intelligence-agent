"""Author utilization and raw-bound checked delivery; synthetic evidence only."""

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from pipeline.contracts import arxiv_author
from pipeline.delivery import DeliveryJob, prepare_documents
from pipeline.persistence.base import Base
from pipeline.quality import audit_batch
from tests.unit.test_persistent_quality import paper


@pytest.fixture
def session():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    try:
        with Session(engine) as value:
            yield value
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    ("metadata", "expected"),
    [
        ({}, None),
        ({"authors": []}, None),
        ({"authors": ["Alice", "Bob"]}, "Alice; Bob"),
        ({"authors": ["A" * 255]}, "A" * 255),
    ],
)
def test_author_projection_preserves_names(metadata, expected):
    assert arxiv_author(metadata) == expected


@pytest.mark.parametrize("authors", [None, "Alice", [123], [""], ["  "], ["a\x00b"], ["a" * 256]])
def test_invalid_or_oversized_authors_are_not_silently_dropped(authors):
    with pytest.raises(ValueError):
        arxiv_author({"authors": authors})


def checked_paper(session, tmp_path):
    source, record, doc, raw, store = paper(session, tmp_path)
    options = dict(source=source, document_ids=(doc.id,), raw_store=raw, store=store)
    legacy_path, legacy_sha = prepare_documents(session, **options)
    legacy = DeliveryJob.model_validate_json(store.read_review(legacy_path, legacy_sha))
    assert legacy.batch.documents[0].author is None
    path, digest = prepare_documents(session, **options, require_quality=True)
    job = DeliveryJob.model_validate_json(store.read_review(path, digest))
    assert job.batch.documents[0].author == "Synthetic Author"
    assert job.batch.documents[0].metadata["authors"] == ["Synthetic Author"]
    assert audit_batch(store, job.batch)["state"] == "AUTOMATED_READY"
    assert prepare_documents(session, **options) == (legacy_path, legacy_sha)
    return store, job


def test_checked_author_and_legacy_export_are_separate(session, tmp_path):
    checked_paper(session, tmp_path)


@pytest.mark.parametrize(
    "change",
    [
        {"author": None},
        {"author": "Invented"},
        {"metadata": {"authors": ["Invented"]}},
        {"body_text": "X" * len("Synthetic line one. Line two.")},
    ],
)
def test_raw_recheck_rejects_missing_author_metadata_and_same_length_body(session, tmp_path, change):
    store, job = checked_paper(session, tmp_path)
    doc = job.batch.documents[0].model_copy(update=change)
    report = audit_batch(store, job.batch.model_copy(update={"documents": (doc,)}))
    assert report["state"] == "REJECT"


def test_one_oversized_author_does_not_poison_other_documents(session, tmp_path):
    store, job = checked_paper(session, tmp_path)
    original = job.batch.documents[0]
    digest = original.evidence.raw_sha256
    content = store.read_raw(f"{digest[:2]}/{digest}.bin", digest)
    entry = content[content.index(b"<entry>") : content.index(b"</entry>") + len(b"</entry>")]
    oversized = (
        entry.replace(b"2601.12345", b"2601.12346")
        .replace(b"Synthetic Author", b"A" * 256)
        .replace(b"Synthetic line one", b"Synthetic other one")
    )
    content = content.replace(b"</feed>", oversized + b"</feed>").replace(
        b"<o:totalResults>1</o:totalResults>", b"<o:totalResults>2</o:totalResults>"
    )
    _, digest = store.put_raw(content)
    evidence = original.evidence.model_copy(update={"raw_sha256": digest})
    valid = original.model_copy(update={"evidence": evidence})
    review = original.model_copy(
        update={
            "external_id": "2601.12346",
            "url": "https://arxiv.org/abs/2601.12346v1",
            "author": None,
            "body_text": "Synthetic other one. Line two.",
            "metadata": {"authors": ["A" * 256]},
            "evidence": evidence,
        }
    )
    report = audit_batch(store, job.batch.model_copy(update={"documents": (valid, review)}))
    assert report["state"] == "REVIEW"
    by_id = {obj["id"]: obj for obj in report["objects"]}
    assert by_id[valid.external_id]["state"] == "AUTOMATED_READY"
    assert by_id[review.external_id]["issues"] == [
        {"level": "REVIEW", "code": "ARXIV_AUTHOR_EXCEEDS_C_LIMIT_REQUIRES_REVIEW"}
    ]
