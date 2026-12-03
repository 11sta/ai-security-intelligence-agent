"""看板统计。"""

from __future__ import annotations

from sqlalchemy import func, select

from app.llm import get_llm
from app.rag.indexer import get_indexer
from app.schemas import StatsOut
from shared.db import session_scope
from shared.models import (
    AffectedAsset,
    AgentRun,
    Asset,
    AttackChain,
    Chunk,
    CveRecord,
    Document,
    Paper,
    Poc,
    Source,
)


async def _group(session, column) -> dict[str, int]:
    rows = (await session.execute(select(column, func.count()).group_by(column))).all()
    return {(str(k) if k is not None else "unknown"): int(v) for k, v in rows}


async def overview() -> StatsOut:
    async with session_scope() as session:
        documents = int((await session.execute(select(func.count()).select_from(Document))).scalar() or 0)
        chunks = int((await session.execute(select(func.count()).select_from(Chunk))).scalar() or 0)
        cves = int((await session.execute(select(func.count()).select_from(CveRecord))).scalar() or 0)
        pocs = int((await session.execute(select(func.count()).select_from(Poc))).scalar() or 0)
        papers = int((await session.execute(select(func.count()).select_from(Paper))).scalar() or 0)
        assets = int((await session.execute(select(func.count()).select_from(Asset))).scalar() or 0)
        chains = int((await session.execute(select(func.count()).select_from(AttackChain))).scalar() or 0)
        runs = int((await session.execute(select(func.count()).select_from(AgentRun))).scalar() or 0)
        affected = int((await session.execute(select(func.count()).select_from(AffectedAsset))).scalar() or 0)

        by_doc_type = await _group(session, Document.doc_type)
        by_ai_category = await _group(session, Document.ai_security_category)
        by_severity = await _group(session, Document.severity)
        by_status = await _group(session, Document.index_status)
        by_source = await _group(session, Document.source_id)

        source_names = dict((await session.execute(select(Source.id, Source.name))).all())

    by_source_named = {source_names.get(k, k): v for k, v in by_source.items()}

    indexer_status: dict = {}
    try:
        indexer_status = await get_indexer().status()
    except Exception:  # noqa: BLE001
        indexer_status = {}

    return StatsOut(
        documents=documents,
        documents_indexed=by_status.get("indexed", 0),
        documents_pending=by_status.get("pending", 0),
        chunks=chunks,
        cves=cves,
        pocs=pocs,
        papers=papers,
        assets=assets,
        attack_chains=chains,
        agent_runs=runs,
        by_doc_type=by_doc_type,
        by_ai_category=by_ai_category,
        by_severity=by_severity,
        by_source=by_source_named,
        llm={"indexer": indexer_status, "affected_assets": affected, **get_llm().stats.as_dict()},
    )
