"""数据浏览器与会话管理。

给「数据管理 / 会话管理」两个页面提供分页列表与按会话分组的读取。
除 delete_session（会话删除）外均为只读；表名/列名代码内写死，不接受原始 SQL。
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any, cast

from sqlalchemy import delete, func, or_, select
from sqlalchemy.engine import CursorResult

from app.schemas import (
    AffectedAssetOut,
    AssetOut,
    ChunkOut,
    FeedbackOut,
    PageMeta,
    PaperOut,
    PocOut,
    SessionOut,
)
from shared.db import session_scope
from shared.models import (
    AffectedAsset,
    AgentRun,
    Asset,
    Chunk,
    Feedback,
    Paper,
    Poc,
)


def _chunk_out(row: Chunk) -> ChunkOut:
    return ChunkOut(
        id=row.id,
        document_id=row.document_id,
        chunk_index=row.chunk_index,
        chunk_type=row.chunk_type,
        text=row.text or "",
        token_count=row.token_count,
        section_path=row.section_path,
        qdrant_point_id=row.qdrant_point_id,
        embedded=bool(row.embedded),
    )


def _asset_out(row: Asset) -> AssetOut:
    return AssetOut(
        id=row.id,
        name=row.name,
        asset_type=row.asset_type,
        vendor=row.vendor,
        product=row.product,
        version=row.version,
        environment=row.environment,
        exposure=row.exposure,
        criticality=row.criticality,
        owner=row.owner,
        tags=list(row.tags or []),
    )


def _affected_out(row: AffectedAsset) -> AffectedAssetOut:
    return AffectedAssetOut(
        asset_id=row.asset_id,
        cve_id=row.cve_id,
        match_type=row.match_type,
        exposure=row.exposure,
        remediable=row.remediable,
        evidence=dict(row.evidence or {}),
    )


def _feedback_out(row: Feedback) -> FeedbackOut:
    return FeedbackOut(
        id=row.id,
        run_id=row.run_id,
        rating=row.rating,
        category=row.category,
        comment=row.comment,
        created_at=row.created_at,
    )


def _poc_out(row: Poc) -> PocOut:
    return PocOut(
        id=row.id,
        url=row.url,
        title=row.title,
        repo_full_name=row.repo_full_name,
        language=row.language,
        stars=row.stars,
        weaponized=bool(row.weaponized),
        description=row.description,
    )


def _paper_out(row: Paper) -> PaperOut:
    return PaperOut(
        id=row.id,
        arxiv_id=row.arxiv_id,
        title=row.title,
        abstract=row.abstract,
        authors=list(row.authors or []),
        categories=list(row.categories or []),
        published_at=row.published_at,
        pdf_url=row.pdf_url,
    )


async def _paginate(
    model: Any,
    conv: Callable[[Any], Any],
    *,
    page: int,
    page_size: int,
    order_by: list[Any],
    conditions: list[Any] | None = None,
    q_fields: list[Any] | None = None,
    q: str | None = None,
) -> tuple[list[Any], PageMeta]:
    page = max(1, page)
    page_size = min(max(1, page_size), 200)

    stmt = select(model)
    count_stmt = select(func.count()).select_from(model)
    conds = list(conditions or [])
    if q and q_fields:
        pattern = f"%{q}%"
        conds.append(or_(*[f.ilike(pattern) for f in q_fields]))
    for c in conds:
        stmt = stmt.where(c)
        count_stmt = count_stmt.where(c)

    stmt = stmt.order_by(*order_by).offset((page - 1) * page_size).limit(page_size)
    async with session_scope() as session:
        rows: Sequence[Any] = (await session.execute(stmt)).scalars().all()
        total = int((await session.execute(count_stmt)).scalar() or 0)

    items = [conv(r) for r in rows]
    meta = PageMeta(page=page, page_size=page_size, total=total, has_next=page * page_size < total)
    return items, meta


async def list_chunks(
    *, page: int = 1, page_size: int = 20, document_id: str | None = None, q: str | None = None
) -> tuple[list[ChunkOut], PageMeta]:
    conds = [Chunk.document_id == document_id] if document_id else []
    return await _paginate(
        Chunk,
        _chunk_out,
        page=page,
        page_size=page_size,
        order_by=[Chunk.document_id, Chunk.chunk_index],
        conditions=conds,
        q_fields=[Chunk.text, Chunk.id],
        q=q,
    )


async def list_pocs(
    *, page: int = 1, page_size: int = 20, q: str | None = None
) -> tuple[list[PocOut], PageMeta]:
    return await _paginate(
        Poc,
        _poc_out,
        page=page,
        page_size=page_size,
        order_by=[Poc.stars.desc().nullslast(), Poc.published_at.desc().nullslast()],
        q_fields=[Poc.title, Poc.repo_full_name, Poc.description],
        q=q,
    )


async def list_papers(
    *, page: int = 1, page_size: int = 20, q: str | None = None
) -> tuple[list[PaperOut], PageMeta]:
    return await _paginate(
        Paper,
        _paper_out,
        page=page,
        page_size=page_size,
        order_by=[Paper.published_at.desc().nullslast(), Paper.arxiv_id.desc().nullslast()],
        q_fields=[Paper.title, Paper.abstract, Paper.arxiv_id],
        q=q,
    )


async def list_assets(
    *, page: int = 1, page_size: int = 20, q: str | None = None
) -> tuple[list[AssetOut], PageMeta]:
    return await _paginate(
        Asset,
        _asset_out,
        page=page,
        page_size=page_size,
        order_by=[Asset.name],
        q_fields=[Asset.name, Asset.product, Asset.vendor],
        q=q,
    )


async def list_affected_assets(
    *, page: int = 1, page_size: int = 20, cve_id: str | None = None, q: str | None = None
) -> tuple[list[AffectedAssetOut], PageMeta]:
    conds = [AffectedAsset.cve_id == cve_id.upper()] if cve_id else []
    return await _paginate(
        AffectedAsset,
        _affected_out,
        page=page,
        page_size=page_size,
        order_by=[AffectedAsset.cve_id, AffectedAsset.asset_id],
        conditions=conds,
        q_fields=[AffectedAsset.cve_id, AffectedAsset.asset_id],
        q=q,
    )


async def list_feedback(
    *, page: int = 1, page_size: int = 20, q: str | None = None
) -> tuple[list[FeedbackOut], PageMeta]:
    return await _paginate(
        Feedback,
        _feedback_out,
        page=page,
        page_size=page_size,
        order_by=[Feedback.created_at.desc()],
        q_fields=[Feedback.comment, Feedback.rating, Feedback.category],
        q=q,
    )


async def list_sessions(
    *, page: int = 1, page_size: int = 20, q: str | None = None
) -> tuple[list[SessionOut], PageMeta]:
    """按 thread_id 把 agent_runs 分组成会话；首问作标题，最近状态/时间作摘要。"""
    page = max(1, page)
    page_size = min(max(1, page_size), 200)

    # 每个 thread 最早一条的 question 作为标题（Postgres DISTINCT ON）。
    first_q = (
        select(AgentRun.thread_id.label("tid"), AgentRun.question.label("title"))
        .distinct(AgentRun.thread_id)
        .order_by(AgentRun.thread_id, AgentRun.created_at.asc())
    ).subquery()
    # 每个 thread 最新一条的 status。
    last_st = (
        select(AgentRun.thread_id.label("tid"), AgentRun.status.label("status"))
        .distinct(AgentRun.thread_id)
        .order_by(AgentRun.thread_id, AgentRun.created_at.desc())
    ).subquery()

    agg = (
        select(
            AgentRun.thread_id.label("thread_id"),
            func.count(AgentRun.id).label("run_count"),
            func.min(AgentRun.created_at).label("first_at"),
            func.max(AgentRun.created_at).label("last_at"),
        )
        .group_by(AgentRun.thread_id)
        .subquery()
    )

    stmt = (
        select(
            agg.c.thread_id,
            agg.c.run_count,
            agg.c.first_at,
            agg.c.last_at,
            first_q.c.title,
            last_st.c.status,
        )
        .outerjoin(first_q, first_q.c.tid == agg.c.thread_id)
        .outerjoin(last_st, last_st.c.tid == agg.c.thread_id)
    )
    count_stmt = select(func.count()).select_from(agg).outerjoin(first_q, first_q.c.tid == agg.c.thread_id)

    if q:
        pattern = f"%{q}%"
        stmt = stmt.where(first_q.c.title.ilike(pattern))
        count_stmt = count_stmt.where(first_q.c.title.ilike(pattern))

    stmt = stmt.order_by(agg.c.last_at.desc().nullslast()).offset((page - 1) * page_size).limit(page_size)

    async with session_scope() as session:
        rows = (await session.execute(stmt)).all()
        total = int((await session.execute(count_stmt)).scalar() or 0)

    items = [
        SessionOut(
            thread_id=thread_id,
            title=title or "",
            run_count=int(run_count or 0),
            first_at=first_at,
            last_at=last_at,
            last_status=status or "unknown",
        )
        for thread_id, run_count, first_at, last_at, title, status in rows
    ]
    meta = PageMeta(page=page, page_size=page_size, total=total, has_next=page * page_size < total)
    return items, meta


async def list_session_runs(thread_id: str) -> list[dict[str, Any]]:
    """某会话的全部轮次（按时间升序）。"""
    async with session_scope() as session:
        result = await session.execute(
            select(AgentRun).where(AgentRun.thread_id == thread_id).order_by(AgentRun.created_at.asc())
        )
        rows = result.scalars().all()

    return [
        {
            "run_id": r.id,
            "thread_id": r.thread_id,
            "question": r.question,
            "answer": r.answer,
            "intent": r.intent,
            "status": r.status,
            "confidence": float(r.confidence) if r.confidence is not None else None,
            "degraded": bool(r.degraded),
            "latency_ms": r.latency_ms,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]


async def delete_session(thread_id: str) -> int:
    """删除某会话的全部轮次（agent_runs 中该 thread_id 的所有行），返回删除行数。"""
    async with session_scope() as session:
        result = await session.execute(delete(AgentRun).where(AgentRun.thread_id == thread_id))
        return int(cast(CursorResult[Any], result).rowcount or 0)
