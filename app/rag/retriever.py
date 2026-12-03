"""混合检索统一入口：dense + sparse 双路召回 → RRF 融合 → 重排 → 兜底。

降级链（保证演示永不空手而归）：
    dense + sparse   →  Qdrant 不可用 →  sparse only  →  仍失败 →  PostgreSQL 关键词兜底
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import UTC, datetime

from sqlalchemy import Integer, bindparam, func, or_, select
from sqlalchemy.sql.elements import BindParameter, ColumnElement

from app.config import settings
from app.logging import logger
from app.rag.embedding import get_embedder
from app.rag.qdrant_store import Hit, build_filter, get_store
from app.rag.rerank import rerank as do_rerank
from app.rag.sparse import sparse_vector
from app.schemas import RetrievalStats, RetrievedChunk
from shared.db import session_scope
from shared.models import Chunk, Document, Source


@dataclass
class RetrievalResult:
    chunks: list[RetrievedChunk] = field(default_factory=list)
    stats: RetrievalStats = field(default_factory=RetrievalStats)


def _ts_to_dt(ts: int | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromtimestamp(int(ts), tz=UTC)
    except (ValueError, OSError, TypeError):
        return None


def hit_to_chunk(hit: Hit, rank: int, mode: str) -> RetrievedChunk:
    p = hit.payload
    return RetrievedChunk(
        chunk_id=hit.chunk_id,
        document_id=hit.document_id,
        text=p.get("text") or "",
        score=hit.score,
        rank=rank,
        mode=mode,
        doc_type=p.get("doc_type") or "other",
        title=p.get("title") or "",
        url=p.get("url") or "",
        source_name=p.get("source_name") or "",
        published_at=_ts_to_dt(p.get("published_ts")),
        section_path=p.get("section_path"),
        matched_fields=[hit.channel] if hit.channel else [],
        ai_security_category=p.get("ai_security_category") or "unknown",
        cve_ids=list(p.get("cve_ids") or []),
    )


def rrf_fuse(channel_hits: list[list[Hit]], k: int = 60) -> list[Hit]:
    """Reciprocal Rank Fusion。同一 chunk 在多路命中则分数累加。"""
    scores: dict[str, float] = {}
    best: dict[str, Hit] = {}
    channels: dict[str, set[str]] = {}

    for hits in channel_hits:
        for rank, hit in enumerate(hits):
            key = hit.chunk_id
            scores[key] = scores.get(key, 0.0) + 1.0 / (k + rank + 1)
            if key not in best or hit.score > best[key].score:
                # 保留原始 payload，但记录最大原始分
                best[key] = Hit(
                    chunk_id=hit.chunk_id,
                    document_id=hit.document_id,
                    score=hit.score,
                    payload=hit.payload,
                    channel=hit.channel,
                )
            channels.setdefault(key, set()).add(hit.channel)

    fused = []
    for key, score in sorted(scores.items(), key=lambda kv: kv[1], reverse=True):
        h = best[key]
        h.payload = dict(h.payload)
        h.payload["_rrf_score"] = score
        h.payload["_channels"] = sorted(channels.get(key, set()))
        fused.append(h)
    return fused


def prefer_body_chunks(candidates: list[Hit], min_body: int) -> list[Hit]:
    """正文块优先，元数据块只在正文不足时补位。

    每篇文档的第 0 块是 meta（标题/类型/来源/摘要）。它天然覆盖查询里的
    专有名词，在稀疏通道上会把正文块挤出 top_k，导致下游只看到"这篇文档
    叫什么"而看不到内容。正文候选够 min_body 篇时直接丢弃 meta；不够时
    才用 meta 补齐，保证"只有元数据的文档"仍可被检索到。
    """
    if not candidates:
        return candidates
    body = [hit for hit in candidates if hit.payload.get("chunk_type") != "meta"]
    meta = [hit for hit in candidates if hit.payload.get("chunk_type") == "meta"]
    if len(body) >= min_body:
        return body
    return body + meta


class Retriever:
    def __init__(self) -> None:
        self.cfg = settings

    # ------------------------------------------------------------ 主入口

    async def retrieve(
        self,
        query: str,
        *,
        top_k: int | None = None,
        doc_types: list[str] | None = None,
        ai_security_only: bool = False,
        cve_ids: list[str] | None = None,
        use_rerank: bool = True,
        exclude_document_ids: list[str] | None = None,
    ) -> RetrievalResult:
        started = time.perf_counter()
        top_k = top_k or self.cfg.retrieval_top_k
        prefetch = max(self.cfg.retrieval_prefetch, top_k * 3)
        degraded: str | None = None

        candidates: list[Hit] = []
        channels: list[list[Hit]] = []
        mode = "hybrid"

        store = get_store()
        flt = build_filter(
            doc_types=doc_types,
            ai_security_only=ai_security_only,
            cve_ids=cve_ids,
            exclude_document_ids=exclude_document_ids,
        )

        # ① 稀疏（本地计算，永远可用）
        try:
            sparse_hits = await store.search_sparse(sparse_vector(query), prefetch, flt)
            if sparse_hits:
                channels.append(sparse_hits)
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"稀疏检索失败: {exc}")
            degraded = "qdrant_sparse_failed"
            sparse_hits = []

        # ② 稠密（需要 embedding 服务）
        embedder = get_embedder()
        if embedder.enabled:
            vector = await embedder.embed_one(query)
            if vector:
                try:
                    dense_hits = await store.search_dense(vector, prefetch, flt)
                    if dense_hits:
                        channels.append(dense_hits)
                except Exception as exc:  # noqa: BLE001
                    logger.warning(f"稠密检索失败: {exc}")
                    degraded = "qdrant_dense_failed"
            else:
                degraded = "embedding_unavailable"
                mode = "sparse"
        else:
            mode = "sparse"
            degraded = degraded or "embedding_disabled"

        # ③ 融合
        if len(channels) > 1:
            candidates = rrf_fuse(channels, k=self.cfg.rrf_k)[:prefetch]
            mode = "hybrid"
        elif len(channels) == 1:
            candidates = channels[0][:prefetch]

        if candidates and self.cfg.retrieval_prefer_body:
            candidates = await self._expand_meta_to_body(candidates, limit=prefetch)
            candidates = prefer_body_chunks(candidates, min_body=top_k)

        # ④ Qdrant 完全无结果 → PG 关键词兜底
        if not candidates:
            pg_hits = await self._postgres_keyword_search(query, prefetch, doc_types, ai_security_only)
            if pg_hits:
                candidates = pg_hits
                mode = "keyword_only"
                degraded = degraded or "qdrant_empty_use_pg"
            elif degraded is None:
                degraded = "no_candidates"

        chunks = [hit_to_chunk(h, i, mode) for i, h in enumerate(candidates)]
        for i, h in enumerate(candidates):
            extra = h.payload.get("_channels") or []
            if extra:
                chunks[i].matched_fields = extra

        # ⑤ 重排
        rerank_enabled = False
        if candidates and use_rerank:
            chunks, rerank_enabled, rerank_reason = await do_rerank(query, chunks, top_k)
            if rerank_reason:
                degraded = f"{degraded},{rerank_reason}" if degraded else rerank_reason
        else:
            chunks = chunks[:top_k]

        latency = int((time.perf_counter() - started) * 1000)
        stats = RetrievalStats(
            mode=mode,
            candidates=len(candidates),
            returned=len(chunks),
            rerank_enabled=rerank_enabled,
            latency_ms=latency,
            degraded_reason=degraded,
        )
        logger.info(
            f"检索完成 mode={mode} candidates={len(candidates)} "
            f"returned={len(chunks)} rerank={rerank_enabled} {latency}ms"
        )
        return RetrievalResult(chunks=chunks, stats=stats)

    # ------------------------------------------------------------ 元数据展开

    async def _expand_meta_to_body(self, candidates: list[Hit], limit: int) -> list[Hit]:
        """元数据命中代表"这篇文档相关"，把它替换成该文档的正文块。

        meta 块里带着标题与来源行，查询中的专有名词（如 "NIST AI 100-2"）
        只会命中它；正文块并不重复标题，于是在稀疏通道里几乎召不回来。
        直接丢弃 meta 会让回答只剩元数据，正确做法是顺着 document_id 取正文。
        """
        meta_hits = [hit for hit in candidates if hit.payload.get("chunk_type") == "meta"]
        if not meta_hits:
            return candidates

        scores: dict[str, float] = {}
        for hit in meta_hits:
            doc_id = hit.document_id
            if doc_id not in scores or hit.score > scores[doc_id]:
                scores[doc_id] = hit.score
        doc_ids = list(scores)[:limit]
        if not doc_ids:
            return candidates

        statement = (
            select(
                Chunk.id.label("chunk_id"),
                Chunk.document_id,
                Chunk.text,
                Chunk.chunk_type,
                Chunk.section_path,
                Document.title,
                Document.url,
                Document.doc_type,
                Document.published_at,
                Document.cve_ids,
                Document.ai_security_category,
                Document.severity,
                func.coalesce(Source.name, Document.source_id).label("source_name"),
            )
            .select_from(Chunk)
            .join(Document, Document.id == Chunk.document_id)
            .outerjoin(Source, Source.id == Document.source_id)
            .where(
                Chunk.document_id.in_(bindparam("meta_doc_ids", expanding=True)),
                Chunk.chunk_type != "meta",
            )
            .order_by(Chunk.document_id, Chunk.chunk_index)
        )
        try:
            async with session_scope() as session:
                rows = (await session.execute(statement, {"meta_doc_ids": doc_ids})).mappings().all()
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"元数据展开失败，保留原候选: {exc}")
            return candidates

        per_document = 2
        seen: dict[str, int] = {}
        expanded: list[Hit] = []
        for row in rows:
            doc_id = row["document_id"]
            used = seen.get(doc_id, 0)
            if used >= per_document:
                continue
            seen[doc_id] = used + 1
            published = row["published_at"]
            expanded.append(
                Hit(
                    chunk_id=row["chunk_id"],
                    document_id=doc_id,
                    score=max(scores.get(doc_id, 0.0) * 0.95, 0.0),
                    channel="meta_expanded",
                    payload={
                        "chunk_id": row["chunk_id"],
                        "document_id": doc_id,
                        "text": row["text"],
                        "chunk_type": row["chunk_type"],
                        "section_path": row["section_path"],
                        "title": row["title"],
                        "url": row["url"],
                        "doc_type": row["doc_type"],
                        "source_name": row["source_name"],
                        "published_ts": int(published.timestamp()) if published else None,
                        "cve_ids": list(row["cve_ids"] or []),
                        "ai_security_category": row["ai_security_category"],
                        "severity": row["severity"],
                    },
                )
            )

        if not expanded:
            return candidates
        expanded.sort(key=lambda hit: hit.score, reverse=True)
        return expanded + candidates

    # ------------------------------------------------------------ PG 兜底

    async def _postgres_keyword_search(
        self,
        query: str,
        limit: int,
        doc_types: list[str] | None,
        ai_security_only: bool,
    ) -> list[Hit]:
        """Qdrant 不可用时的最后一道防线：PG ILIKE 关键词匹配。"""
        from app.rag.sparse import tokenize

        tokens = [t for t in tokenize(query) if len(t) >= 2][:8]
        if not tokens:
            tokens = [query[:20]]

        params: dict = {f"t{i}": f"%{t}%" for i, t in enumerate(tokens)}
        params["limit"] = limit
        matches: list[ColumnElement[bool]] = []
        for i in range(len(tokens)):
            pattern: BindParameter[str] = bindparam(f"t{i}")
            matches.extend((Chunk.text.ilike(pattern), Document.title.ilike(pattern)))
        statement = (
            select(
                Chunk.id.label("chunk_id"),
                Chunk.document_id,
                Chunk.text,
                Chunk.chunk_type,
                Document.title,
                Document.url,
                Document.doc_type,
                func.coalesce(Source.name, Document.source_id).label("source_name"),
                Document.published_at,
                Document.cve_ids,
                Document.ai_security_category,
                Document.severity,
            )
            .select_from(Chunk)
            .join(Document, Document.id == Chunk.document_id)
            .outerjoin(Source, Source.id == Document.source_id)
            .where(or_(*matches))
        )
        if doc_types:
            statement = statement.where(Document.doc_type.in_(bindparam("doc_types", expanding=True)))
            params["doc_types"] = list(doc_types)
        if ai_security_only:
            statement = statement.where(Document.ai_security_category != "none")
        statement = statement.order_by(Document.published_at.desc().nullslast()).limit(
            bindparam("limit", type_=Integer)
        )

        try:
            async with session_scope() as session:
                rows = (await session.execute(statement, params)).mappings().all()
        except Exception as exc:  # noqa: BLE001
            logger.error(f"PG 关键词兜底也失败: {exc}")
            return []

        hits: list[Hit] = []
        for i, row in enumerate(rows):
            published = row["published_at"]
            hits.append(
                Hit(
                    chunk_id=row["chunk_id"],
                    document_id=row["document_id"],
                    score=1.0 - i * 0.01,
                    channel="pg_keyword",
                    payload={
                        "chunk_id": row["chunk_id"],
                        "document_id": row["document_id"],
                        "text": row["text"],
                        "chunk_type": row["chunk_type"],
                        "title": row["title"],
                        "url": row["url"],
                        "doc_type": row["doc_type"],
                        "source_name": row["source_name"],
                        "published_ts": int(published.timestamp()) if published else None,
                        "cve_ids": list(row["cve_ids"] or []),
                        "ai_security_category": row["ai_security_category"],
                        "severity": row["severity"],
                    },
                )
            )
        return hits


_retriever: Retriever | None = None


def get_retriever() -> Retriever:
    global _retriever
    if _retriever is None:
        _retriever = Retriever()
    return _retriever
