"""Body chunks outrank metadata chunks; metadata only fills a shortfall."""

from __future__ import annotations

from app.rag.qdrant_store import Hit
from app.rag.retriever import prefer_body_chunks


def hit(chunk_id: str, chunk_type: str, score: float) -> Hit:
    return Hit(
        chunk_id=chunk_id,
        document_id=f"doc-{chunk_id}",
        score=score,
        payload={"chunk_id": chunk_id, "chunk_type": chunk_type, "text": chunk_id},
    )


def test_body_chunks_displace_metadata_when_enough() -> None:
    candidates = [
        hit("m1", "meta", 0.90),
        hit("b1", "body", 0.31),
        hit("m2", "meta", 0.80),
        hit("b2", "body", 0.25),
    ]

    kept = prefer_body_chunks(candidates, min_body=2)

    assert [c.chunk_id for c in kept] == ["b1", "b2"]


def test_metadata_fills_shortfall_after_body() -> None:
    candidates = [
        hit("m1", "meta", 0.90),
        hit("b1", "body", 0.20),
    ]

    kept = prefer_body_chunks(candidates, min_body=2)

    assert [c.chunk_id for c in kept] == ["b1", "m1"]


def test_metadata_only_corpus_stays_reachable() -> None:
    candidates = [hit("m1", "meta", 0.5), hit("m2", "meta", 0.4)]

    kept = prefer_body_chunks(candidates, min_body=2)

    assert [c.chunk_id for c in kept] == ["m1", "m2"]


def test_empty_candidates_pass_through() -> None:
    assert prefer_body_chunks([], min_body=8) == []
