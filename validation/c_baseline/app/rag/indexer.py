"""索引器：把队友写进 PG 的 documents 变成可检索的向量。

这是两人之间的握手实现：
    队友 INSERT  →  index_status = 'pending'
    本模块扫描    →  分块 + 向量化 + 入 Qdrant
    回写          →  index_status = 'indexed' / 'failed'

失败不影响对方继续采集 —— 下一轮扫描会重试。
"""

from __future__ import annotations

import time
from datetime import datetime, timezone

from qdrant_client.http import models as qm
from sqlalchemy import delete, func, select

from app.config import settings
from app.logging import logger
from app.rag.chunking import chunk_document
from app.rag.embedding import get_embedder
from app.rag.qdrant_store import DENSE, SPARSE, get_store, point_id
from app.rag.sparse import sparse_vector
from shared.db import session_scope
from shared.enums import IndexStatus
from shared.models import Chunk, Document, Source


class Indexer:
    def __init__(self) -> None:
        self.cfg = settings

    # ------------------------------------------------------------ 批量

    async def index_pending(self, limit: int | None = None) -> dict:
        """扫描 pending 文档并建索引。返回本轮统计。"""
        limit = limit or self.cfg.indexer_batch_size
        started = time.perf_counter()

        async with session_scope() as session:
            rows = (
                await session.execute(
                    select(Document)
                    .where(Document.index_status == IndexStatus.PENDING.value)
                    .order_by(Document.ingested_at.asc())
                    .limit(limit)
                )
            ).scalars().all()
            docs = list(rows)
            source_names = dict(
                (await session.execute(select(Source.id, Source.name))).all()
            )

        if not docs:
            return {"scanned": 0, "indexed": 0, "failed": 0, "chunks": 0, "elapsed_ms": 0}

        indexed = failed = chunks_total = 0
        for doc in docs:
            try:
                n = await self.index_document(doc, source_names)
                chunks_total += n
                indexed += 1
            except Exception as exc:  # noqa: BLE001
                failed += 1
                logger.exception(f"文档索引失败 doc={doc.id}: {exc}")
                await self._mark(doc.id, IndexStatus.FAILED, error=str(exc)[:500])

        elapsed = int((time.perf_counter() - started) * 1000)
        logger.info(
            f"索引轮次完成: scanned={len(docs)} indexed={indexed} "
            f"failed={failed} chunks={chunks_total} {elapsed}ms"
        )
        return {
            "scanned": len(docs),
            "indexed": indexed,
            "failed": failed,
            "chunks": chunks_total,
            "elapsed_ms": elapsed,
        }

    # ------------------------------------------------------------ 单篇

    async def index_document(self, doc: Document, source_names: dict[str, str] | None = None) -> int:
        source_name = (source_names or {}).get(doc.source_id, doc.source_id)
        published_ts = int(doc.published_at.timestamp()) if doc.published_at else None

        metadata = {
            "source_name": source_name,
            "published_at": doc.published_at.isoformat() if doc.published_at else None,
            "cve_ids": list(doc.cve_ids or []),
            "vendors": list(doc.vendors or []),
            "products": list(doc.products or []),
            "tags": list(doc.tags or []),
            "severity": doc.severity,
            "ai_security_category": doc.ai_security_category,
        }

        chunks = chunk_document(
            title=doc.title,
            body_text=doc.body_text,
            doc_type=doc.doc_type,
            summary=doc.summary,
            metadata=metadata,
        )
        if not chunks:
            await self._mark(doc.id, IndexStatus.SKIPPED, chunk_count=0)
            return 0

        # 稠密向量（可能不可用 → 只写稀疏，系统降级为关键词检索）
        dense_vectors: list[list[float]] | None = None
        embedder = get_embedder()
        if embedder.enabled:
            try:
                dense_vectors = await embedder.embed([c.text for c in chunks])
            except Exception as exc:  # noqa: BLE001
                logger.warning(f"向量化失败，本篇降级为仅稀疏索引 doc={doc.id}: {exc}")
                dense_vectors = None

        store = get_store()
        await store.ensure_collection()

        points: list[qm.PointStruct] = []
        for i, chunk in enumerate(chunks):
            pid = point_id(doc.id, chunk.chunk_index)
            vector: dict = {SPARSE: sparse_vector(chunk.text)}
            if dense_vectors and i < len(dense_vectors):
                vector[DENSE] = dense_vectors[i]
            points.append(
                qm.PointStruct(
                    id=pid,
                    vector=vector,
                    payload={
                        "chunk_id": pid,
                        "document_id": doc.id,
                        "chunk_index": chunk.chunk_index,
                        "chunk_type": chunk.chunk_type,
                        "section_path": chunk.section_path,
                        "doc_type": doc.doc_type,
                        "source_id": doc.source_id,
                        "source_name": source_name,
                        "title": doc.title,
                        "url": doc.url,
                        "lang": doc.lang,
                        "author": doc.author,
                        "published_ts": published_ts,
                        "cve_ids": list(doc.cve_ids or []),
                        "vendors": list(doc.vendors or []),
                        "products": list(doc.products or []),
                        "severity": doc.severity,
                        "ai_security_category": doc.ai_security_category,
                        "has_dense": dense_vectors is not None,
                        "text": chunk.text,
                    },
                )
            )

        # 幂等：先清掉旧向量与旧分块
        await store.delete_document(doc.id)
        await store.upsert(points, wait=True)

        async with session_scope() as session:
            await session.execute(delete(Chunk).where(Chunk.document_id == doc.id))
            session.add_all(
                [
                    Chunk(
                        id=point_id(doc.id, c.chunk_index),
                        document_id=doc.id,
                        chunk_index=c.chunk_index,
                        chunk_type=c.chunk_type,
                        text=c.text,
                        token_count=c.token_count,
                        section_path=c.section_path,
                        qdrant_point_id=point_id(doc.id, c.chunk_index),
                        embedded=dense_vectors is not None,
                    )
                    for c in chunks
                ]
            )
            await session.execute(
                Document.__table__.update()
                .where(Document.__table__.c.id == doc.id)
                .values(
                    chunk_count=len(chunks),
                    index_status=IndexStatus.INDEXED.value,
                    index_error=None,
                    indexed_at=datetime.now(timezone.utc),
                )
            )
        return len(chunks)

    async def _mark(
        self,
        document_id: str,
        status: IndexStatus,
        *,
        chunk_count: int | None = None,
        error: str | None = None,
    ) -> None:
        values: dict = {"index_status": status.value, "index_error": error}
        if chunk_count is not None:
            values["chunk_count"] = chunk_count
        async with session_scope() as session:
            await session.execute(
                Document.__table__.update()
                .where(Document.__table__.c.id == document_id)
                .values(**values)
            )

    # ------------------------------------------------------------ 统计

    async def status(self) -> dict:
        async with session_scope() as session:
            total = (await session.execute(select(func.count()).select_from(Document))).scalar() or 0
            rows = (
                await session.execute(
                    select(Document.index_status, func.count()).group_by(Document.index_status)
                )
            ).all()
            chunks = (await session.execute(select(func.count()).select_from(Chunk))).scalar() or 0
        by_status = {str(s): int(c) for s, c in rows}
        return {
            "documents": int(total),
            "chunks": int(chunks),
            "by_status": by_status,
            "pending": by_status.get("pending", 0),
            "indexed": by_status.get("indexed", 0),
            "failed": by_status.get("failed", 0),
            "qdrant_points": await get_store().count(),
            "embedding_backend": self.cfg.embedding_backend,
        }


_indexer: Indexer | None = None


def get_indexer() -> Indexer:
    global _indexer
    if _indexer is None:
        _indexer = Indexer()
    return _indexer
