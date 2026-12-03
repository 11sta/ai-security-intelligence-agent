"""Regression checks for C's typed adapters; no model, service or database access."""

from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from sqlalchemy import update
from sqlalchemy.dialects import postgresql

from app.rag import embedding
from app.rag.qdrant_store import PAYLOAD_INDEXES, QdrantStore
from app.repo import documents
from shared.models import Document


@pytest.mark.asyncio
async def test_document_array_filter_preserves_bound_any_query(monkeypatch):
    result = Mock()
    result.all.return_value = []
    result.scalar.return_value = 0
    session = SimpleNamespace(execute=AsyncMock(return_value=result))

    @asynccontextmanager
    async def scope():
        yield session

    monkeypatch.setattr(documents, "session_scope", scope)
    value = "CVE-2026-0001' OR 1=1 --"
    items, meta = await documents.list_documents(cve_id=value)
    assert items == [] and meta.total == 0
    assert session.execute.await_count == 2
    for call in session.execute.await_args_list:
        compiled = call.args[0].compile(dialect=postgresql.dialect())
        assert "ANY (documents.cve_ids)" in str(compiled)
        assert value not in str(compiled) and value in compiled.params.values()


def test_index_update_preserves_existing_sql_shape():
    old = (
        Document.__table__.update()
        .where(Document.__table__.c.id == "synthetic")
        .values(index_status="indexed")
    )
    new = update(Document).where(Document.__table__.c.id == "synthetic").values(index_status="indexed")
    old_sql = old.compile(dialect=postgresql.dialect())
    new_sql = new.compile(dialect=postgresql.dialect())
    assert str(old_sql) == str(new_sql)
    assert old_sql.params == new_sql.params


def test_real_scheduler_satisfies_validated_runtime_boundary():
    from app.main import _IndexScheduler, scheduler

    assert isinstance(scheduler, _IndexScheduler)
    assert not scheduler.running


@pytest.mark.asyncio
async def test_existing_payload_indexes_are_not_recreated():
    client = SimpleNamespace(
        get_collection=AsyncMock(return_value=SimpleNamespace(payload_schema=dict.fromkeys(PAYLOAD_INDEXES))),
        create_payload_index=AsyncMock(),
    )
    store = QdrantStore()
    store._client = client
    await store._ensure_payload_indexes()
    client.create_payload_index.assert_not_awaited()


@pytest.mark.asyncio
async def test_only_missing_payload_indexes_are_created():
    missing = next(iter(PAYLOAD_INDEXES))
    client = SimpleNamespace(
        get_collection=AsyncMock(
            return_value=SimpleNamespace(
                payload_schema={key: None for key in PAYLOAD_INDEXES if key != missing}
            )
        ),
        create_payload_index=AsyncMock(),
    )
    store = QdrantStore()
    store._client = client
    await store._ensure_payload_indexes()
    client.create_payload_index.assert_awaited_once_with(
        collection_name=store.collection, field_name=missing, field_schema=PAYLOAD_INDEXES[missing]
    )


@pytest.mark.asyncio
async def test_optional_encoder_is_lazy_cached_and_preserves_arguments(monkeypatch):
    vector = SimpleNamespace(tolist=lambda: [0.0, 1.0])
    model = SimpleNamespace(encode=Mock(return_value=[vector]))
    constructor = Mock(return_value=model)
    loader = Mock(return_value=SimpleNamespace(SentenceTransformer=constructor))
    monkeypatch.setattr(embedding, "import_module", loader)
    client = embedding.EmbeddingClient()
    loader.assert_not_called()
    assert await client._embed_local(["synthetic"]) == [[0.0, 1.0]]
    assert await client._embed_local(["synthetic"]) == [[0.0, 1.0]]
    loader.assert_called_once_with("sentence_transformers")
    constructor.assert_called_once_with(client.cfg.embedding_local_path, trust_remote_code=True)
    model.encode.assert_called_with(["synthetic"], normalize_embeddings=True, batch_size=1)


@pytest.mark.asyncio
async def test_missing_optional_dependency_preserves_import_error(monkeypatch):
    error = ModuleNotFoundError("synthetic missing optional dependency")
    monkeypatch.setattr(embedding, "import_module", Mock(side_effect=error))
    with pytest.raises(embedding.EmbeddingError) as caught:
        await embedding.EmbeddingClient()._embed_local(["synthetic"])
    assert caught.value.__cause__ is error


@pytest.mark.asyncio
async def test_invalid_optional_encoder_is_not_cached(monkeypatch):
    monkeypatch.setattr(
        embedding,
        "import_module",
        Mock(return_value=SimpleNamespace(SentenceTransformer=lambda *a, **k: object())),
    )
    client = embedding.EmbeddingClient()
    with pytest.raises(embedding.EmbeddingError, match="does not implement encode"):
        await client._embed_local(["synthetic"])
    assert client._local_model is None
