"""Qdrant 单集合：dense + sparse 命名向量，一套完成混合检索。

为什么用单集合：免去跨集合融合逻辑；用 payload 的 doc_type / ai_security_category 过滤即可。
点 ID = uuid5(document_id, chunk_index)，保证重复索引幂等。
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from qdrant_client import AsyncQdrantClient
from qdrant_client.http import models as qm

from app.config import settings
from app.logging import logger

DENSE = "dense"
SPARSE = "sparse"

# 需要建索引的 payload 字段 —— 不建索引过滤会退化为全表扫描
PAYLOAD_INDEXES: dict[str, qm.PayloadSchemaType] = {
    "document_id": qm.PayloadSchemaType.KEYWORD,
    "chunk_type": qm.PayloadSchemaType.KEYWORD,
    "doc_type": qm.PayloadSchemaType.KEYWORD,
    "source_name": qm.PayloadSchemaType.KEYWORD,
    "lang": qm.PayloadSchemaType.KEYWORD,
    "ai_security_category": qm.PayloadSchemaType.KEYWORD,
    "severity": qm.PayloadSchemaType.KEYWORD,
    "cve_ids": qm.PayloadSchemaType.KEYWORD,
    "vendors": qm.PayloadSchemaType.KEYWORD,
    "products": qm.PayloadSchemaType.KEYWORD,
    "published_ts": qm.PayloadSchemaType.INTEGER,
}


@dataclass
class Hit:
    chunk_id: str
    document_id: str
    score: float
    payload: dict[str, Any]
    channel: str = ""


def point_id(document_id: str, chunk_index: int) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"{document_id}::{chunk_index}"))


def build_filter(
    *,
    doc_types: list[str] | None = None,
    ai_security_only: bool = False,
    cve_ids: list[str] | None = None,
    sources: list[str] | None = None,
    exclude_document_ids: list[str] | None = None,
) -> qm.Filter | None:
    must: list[qm.Condition] = []
    must_not: list[qm.Condition] = []

    if doc_types:
        must.append(qm.FieldCondition(key="doc_type", match=qm.MatchAny(any=list(doc_types))))
    if cve_ids:
        must.append(qm.FieldCondition(key="cve_ids", match=qm.MatchAny(any=list(cve_ids))))
    if sources:
        must.append(qm.FieldCondition(key="source_name", match=qm.MatchAny(any=list(sources))))
    if exclude_document_ids:
        must_not.append(
            qm.FieldCondition(key="document_id", match=qm.MatchAny(any=list(exclude_document_ids)))
        )
    if ai_security_only:
        # 只要显式判定为"非 AI 安全"的才排除；
        # 队友的分类器还没跑时（unknown）仍保留，避免检索结果全空
        must_not.append(
            qm.FieldCondition(key="ai_security_category", match=qm.MatchValue(value="none"))
        )

    if not must and not must_not:
        return None
    return qm.Filter(must=must or None, must_not=must_not or None)


class QdrantStore:
    def __init__(self) -> None:
        self.cfg = settings
        self.collection = settings.qdrant_collection
        self._client: AsyncQdrantClient | None = None

    # ------------------------------------------------------------ 连接

    @property
    def client(self) -> AsyncQdrantClient:
        if self._client is None:
            self._client = AsyncQdrantClient(
                url=self.cfg.qdrant_url,
                api_key=self.cfg.qdrant_api_key or None,
                timeout=30,
            )
        return self._client

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.close()
            self._client = None

    async def ping(self) -> bool:
        try:
            await self.client.get_collections()
            return True
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"Qdrant 不可达: {exc}")
            return False

    # ------------------------------------------------------------ 集合管理

    async def ensure_collection(self, recreate: bool = False) -> None:
        dim = self.cfg.embedding_dim
        exists = await self.client.collection_exists(self.collection)

        if exists and recreate:
            logger.warning(f"删除并重建集合 {self.collection}")
            await self.client.delete_collection(self.collection)
            exists = False

        if not exists:
            await self.client.create_collection(
                collection_name=self.collection,
                vectors_config={
                    DENSE: qm.VectorParams(
                        size=dim,
                        distance=qm.Distance.COSINE,
                        hnsw_config=qm.HnswConfigDiff(m=16, ef_construct=128),
                    )
                },
                sparse_vectors_config={SPARSE: qm.SparseVectorParams()},
                optimizers_config=qm.OptimizersConfigDiff(indexing_threshold=10000),
            )
            logger.info(f"已创建 Qdrant 集合 {self.collection}（dense={dim}, sparse=on）")

        await self._ensure_payload_indexes()
        info = await self.client.get_collection(self.collection)
        logger.info(
            f"Qdrant 集合 {self.collection}: points={info.points_count} "
            f"status={getattr(info, 'status', '?')}"
        )

    async def _ensure_payload_indexes(self) -> None:
        try:
            existing = {f.name for f in (await self.client.get_collection(self.collection)).payload_schema}
        except Exception:  # noqa: BLE001
            existing = set()
        for field_name, schema in PAYLOAD_INDEXES.items():
            if field_name in existing:
                continue
            try:
                await self.client.create_payload_index(
                    collection_name=self.collection,
                    field_name=field_name,
                    field_schema=schema,
                )
            except Exception as exc:  # noqa: BLE001
                logger.debug(f"payload 索引 {field_name} 创建跳过: {exc}")

    # ------------------------------------------------------------ 写入

    async def upsert(
        self,
        points: list[qm.PointStruct],
        wait: bool = True,
    ) -> int:
        if not points:
            return 0
        for i in range(0, len(points), 128):
            await self.client.upsert(
                collection_name=self.collection,
                points=points[i : i + 128],
                wait=wait,
            )
        return len(points)

    async def delete_document(self, document_id: str) -> None:
        await self.client.delete(
            collection_name=self.collection,
            points_selector=qm.FilterSelector(
                filter=qm.Filter(
                    must=[
                        qm.FieldCondition(
                            key="document_id", match=qm.MatchValue(value=document_id)
                        )
                    ]
                )
            ),
            wait=True,
        )

    async def count(self) -> int:
        try:
            info = await self.client.get_collection(self.collection)
            return int(info.points_count or 0)
        except Exception:  # noqa: BLE001
            return 0

    # ------------------------------------------------------------ 检索

    async def search_dense(
        self,
        vector: list[float],
        limit: int,
        flt: qm.Filter | None = None,
    ) -> list[Hit]:
        res = await self.client.query_points(
            collection_name=self.collection,
            query=vector,
            using=DENSE,
            limit=limit,
            query_filter=flt,
            with_payload=True,
            with_vectors=False,
        )
        return [self._to_hit(p, "dense") for p in res.points]

    async def search_sparse(
        self,
        vector: qm.SparseVector,
        limit: int,
        flt: qm.Filter | None = None,
    ) -> list[Hit]:
        if not vector.indices:
            return []
        res = await self.client.query_points(
            collection_name=self.collection,
            query=vector,
            using=SPARSE,
            limit=limit,
            query_filter=flt,
            with_payload=True,
            with_vectors=False,
        )
        return [self._to_hit(p, "sparse") for p in res.points]

    @staticmethod
    def _to_hit(point: qm.ScoredPoint, channel: str) -> Hit:
        payload = dict(point.payload or {})
        return Hit(
            chunk_id=str(payload.get("chunk_id") or point.id),
            document_id=str(payload.get("document_id") or ""),
            score=float(point.score or 0.0),
            payload=payload,
            channel=channel,
        )


_store: QdrantStore | None = None


def get_store() -> QdrantStore:
    global _store
    if _store is None:
        _store = QdrantStore()
    return _store


async def close_store() -> None:
    global _store
    if _store is not None:
        await _store.aclose()
        _store = None
