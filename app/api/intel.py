"""情报读取与运维接口。"""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, HTTPException, Path, Query
from sqlalchemy import func, select

from app.rag.indexer import get_indexer
from app.rag.qdrant_store import get_store
from app.repo import documents as doc_repo
from app.repo import stats as stats_repo
from app.repo.asset_assessments import get_asset_assessment
from app.repo.cves import get_cve, get_cve_detail, list_attack_chains, list_cves
from app.schemas import (
    CveOut,
    DocumentOut,
    PageMeta,
    SourceOut,
    StatsOut,
)
from app.tools import tool_metadata
from pipeline.enrich.asset_match import AssetAssessment
from shared.db import session_scope
from shared.models import AgentRun

router = APIRouter(prefix="/api", tags=["intel"])


# ---------------------------------------------------------------- 概览


@router.get("/stats", response_model=StatsOut, summary="全局统计（看板数据源）")
async def get_stats() -> StatsOut:
    return await stats_repo.overview()


@router.get("/sources", response_model=list[SourceOut], summary="情报源列表与健康度")
async def get_sources(q: str | None = None) -> list[SourceOut]:
    return await doc_repo.list_sources(q=q)


@router.get("/index/status", summary="索引进度")
async def index_status() -> dict:
    return await get_indexer().status()


# ---------------------------------------------------------------- 文档


@router.get("/documents", summary="文档列表")
async def get_documents(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=200),
    doc_type: str | None = None,
    ai_security_category: str | None = None,
    source_id: str | None = None,
    cve_id: str | None = None,
    index_status: str | None = None,
    q: str | None = None,
    published_after: datetime | None = None,
) -> dict:
    items, meta = await doc_repo.list_documents(
        page=page,
        page_size=page_size,
        doc_type=doc_type,
        ai_security_category=ai_security_category,
        source_id=source_id,
        cve_id=cve_id,
        index_status=index_status,
        q=q,
        published_after=published_after,
    )
    return {"items": [i.model_dump(mode="json") for i in items], "meta": meta.model_dump()}


@router.get("/documents/{document_id}", response_model=DocumentOut, summary="文档详情")
async def get_document(document_id: str, include_body: bool = True) -> DocumentOut:
    doc = await doc_repo.get_document(document_id, include_body=include_body)
    if not doc:
        raise HTTPException(status_code=404, detail="文档不存在")
    return doc


# ---------------------------------------------------------------- CVE


@router.get("/cves")
async def get_cves(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=200),
    severity: str | None = None,
    ai_security_only: bool = False,
    kev_only: bool = False,
    has_poc: bool = False,
    q: str | None = None,
) -> dict:
    items, meta = await list_cves(
        page=page,
        page_size=page_size,
        severity=severity,
        ai_security_only=ai_security_only,
        kev_only=kev_only,
        has_poc=has_poc,
        q=q,
    )
    return {"items": [i.model_dump(mode="json") for i in items], "meta": meta.model_dump()}


@router.get("/cves/{cve_id}", response_model=CveOut, summary="单个 CVE")
async def get_cve_one(cve_id: str) -> CveOut:
    item = await get_cve(cve_id)
    if not item:
        raise HTTPException(status_code=404, detail="CVE 不存在")
    return item


@router.get("/cves/{cve_id}/detail", summary="CVE 完整档案（含 POC/论文/资产/攻击链）")
async def get_cve_full(cve_id: str) -> dict:
    detail = await get_cve_detail(cve_id)
    if not detail:
        raise HTTPException(status_code=404, detail="CVE 不存在")
    return detail


@router.get("/cves/{cve_id}/assets/{asset_id}/assessment", response_model=AssetAssessment)
async def assess_cve_asset(
    cve_id: str = Path(pattern=r"^CVE-[0-9]{4}-[0-9]{4,}$", max_length=32),
    asset_id: str = Path(min_length=1, max_length=64),
) -> AssetAssessment:
    """Read-only version screening; never saves a confirmed impact relation."""
    result = await get_asset_assessment(cve_id, asset_id)
    if result is None:
        raise HTTPException(status_code=404, detail="CVE or asset not found")
    return result


@router.get("/attack-chains", summary="攻击链列表")
async def get_attack_chains(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=200),
    cve_id: str | None = None,
    q: str | None = None,
) -> dict:
    items, meta = await list_attack_chains(page=page, page_size=page_size, cve_id=cve_id, q=q)
    return {"items": [i.model_dump(mode="json") for i in items], "meta": meta.model_dump()}


# ---------------------------------------------------------------- Agent 运行轨迹


@router.get("/runs", summary="问答历史")
async def get_runs(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    thread_id: str | None = None,
    status: str | None = None,
    q: str | None = None,
) -> dict:
    stmt = select(AgentRun)
    count_stmt = select(func.count()).select_from(AgentRun)
    conds = []
    if thread_id:
        conds.append(AgentRun.thread_id == thread_id)
    if status:
        conds.append(AgentRun.status == status)
    if q:
        conds.append(AgentRun.question.ilike(f"%{q}%"))
    for c in conds:
        stmt = stmt.where(c)
        count_stmt = count_stmt.where(c)
    stmt = stmt.order_by(AgentRun.created_at.desc()).offset((page - 1) * page_size).limit(page_size)

    async with session_scope() as session:
        rows = (await session.execute(stmt)).scalars().all()
        total = int((await session.execute(count_stmt)).scalar() or 0)

    return {
        "items": [
            {
                "run_id": r.id,
                "thread_id": r.thread_id,
                "question": r.question,
                "intent": r.intent,
                "status": r.status,
                "confidence": float(r.confidence) if r.confidence is not None else None,
                "degraded": r.degraded,
                "latency_ms": r.latency_ms,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ],
        "meta": PageMeta(
            page=page, page_size=page_size, total=total, has_next=page * page_size < total
        ).model_dump(),
    }


@router.get("/runs/{run_id}", summary="单次运行的完整轨迹")
async def get_run(run_id: str) -> dict:
    async with session_scope() as session:
        row = (await session.execute(select(AgentRun).where(AgentRun.id == run_id))).scalar_one_or_none()
    if not row:
        raise HTTPException(status_code=404, detail="运行记录不存在")
    return {
        "run_id": row.id,
        "thread_id": row.thread_id,
        "question": row.question,
        "intent": row.intent,
        "status": row.status,
        "plan": row.plan,
        "steps": row.steps,
        "tool_calls": row.tool_calls,
        "citations": row.citations,
        "answer": row.answer,
        "critic_verdict": row.critic_verdict,
        "confidence": float(row.confidence) if row.confidence is not None else None,
        "degraded": row.degraded,
        "degradation_reasons": row.degradation_reasons,
        "latency_ms": row.latency_ms,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


# ---------------------------------------------------------------- 自省 / 运维


@router.get("/tools", summary="Agent 可用工具清单")
async def get_tools() -> dict:
    return {"tools": tool_metadata()}


@router.get("/graph", summary="LangGraph 状态图（Mermaid）")
async def get_graph() -> dict:
    from app.graph import graph_mermaid

    return {"mermaid": graph_mermaid()}


@router.post("/admin/index", summary="立即触发一次待处理文档索引")
async def trigger_index(limit: int = Query(50, ge=1, le=500)) -> dict:
    return await get_indexer().index_pending(limit=limit)


@router.post("/admin/init-infra", summary="确保 Qdrant 集合与 payload 索引存在")
async def init_infra(recreate: bool = False) -> dict:
    store = get_store()
    await store.ensure_collection(recreate=recreate)
    return {"collection": store.collection, "points": await store.count(), "recreated": recreate}
