"""PostgreSQL fallback builds bound expressions, never interpolated user SQL."""

from contextlib import asynccontextmanager
from datetime import UTC, datetime
from unittest.mock import AsyncMock, Mock

import pytest
from sqlalchemy.dialects import postgresql

from app.rag import retriever


def isolated_session(monkeypatch, rows):
    result = Mock()
    result.mappings.return_value.all.return_value = rows
    session = Mock()
    session.execute = AsyncMock(return_value=result)

    @asynccontextmanager
    async def scope():
        yield session

    monkeypatch.setattr(retriever, "session_scope", scope)
    return session


@pytest.mark.asyncio
async def test_filters_and_payload_preserve_bound_repository_contract(monkeypatch):
    published = datetime(2026, 1, 1, tzinfo=UTC)
    session = isolated_session(
        monkeypatch,
        [
            {
                "chunk_id": "synthetic-chunk",
                "document_id": "synthetic-doc",
                "text": "Synthetic chunk",
                "chunk_type": "body",
                "title": "Synthetic title",
                "url": "https://example.com/synthetic",
                "doc_type": "advisory",
                "source_name": "Synthetic source",
                "published_at": published,
                "cve_ids": ["CVE-2026-0001"],
                "ai_security_category": "infra",
                "severity": "high",
            }
        ],
    )

    hits = await retriever.Retriever()._postgres_keyword_search("security", 3, ["advisory"], True)

    statement, params = session.execute.await_args.args
    sql = str(statement.compile(dialect=postgresql.dialect()))
    assert params == {"t0": "%security%", "limit": 3, "doc_types": ["advisory"]}
    assert "LEFT OUTER JOIN sources" in sql
    assert "coalesce(sources.name, documents.source_id) AS source_name" in sql
    assert "documents.doc_type IN" in sql
    assert "documents.ai_security_category !=" in sql
    assert "ORDER BY documents.published_at DESC NULLS LAST" in sql
    assert len(hits) == 1
    assert hits[0].channel == "pg_keyword" and hits[0].score == 1.0
    assert hits[0].payload["published_ts"] == int(published.timestamp())
    assert hits[0].payload["source_name"] == "Synthetic source"


@pytest.mark.asyncio
@pytest.mark.parametrize("query", ["", "%' OR 1=1 --", "'; DROP TABLE documents; --"])
async def test_empty_or_malicious_fallback_input_is_bound(monkeypatch, query):
    session = isolated_session(monkeypatch, [])
    # Force the existing no-token path so punctuation is exercised as user input.
    monkeypatch.setattr("app.rag.sparse.tokenize", lambda value: [])

    assert await retriever.Retriever()._postgres_keyword_search(query, 2, None, False) == []

    statement, params = session.execute.await_args.args
    sql = str(statement.compile(dialect=postgresql.dialect()))
    assert params == {"t0": f"%{query[:20]}%", "limit": 2}
    assert "DROP TABLE" not in sql and "OR 1=1" not in sql
    assert "documents.doc_type IN" not in sql
    assert "documents.ai_security_category !=" not in sql


@pytest.mark.asyncio
async def test_token_budget_stays_at_eight(monkeypatch):
    session = isolated_session(monkeypatch, [])
    monkeypatch.setattr("app.rag.sparse.tokenize", lambda value: [f"token{i}" for i in range(12)])

    assert await retriever.Retriever()._postgres_keyword_search("synthetic", 4, [], False) == []

    _, params = session.execute.await_args.args
    assert params == {**{f"t{i}": f"%token{i}%" for i in range(8)}, "limit": 4}
