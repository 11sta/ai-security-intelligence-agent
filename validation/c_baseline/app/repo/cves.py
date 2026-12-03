"""CVE / POC / 论文 / 资产 / 攻击链读取。"""

from __future__ import annotations

from typing import Any

from sqlalchemy import func, or_, select

from app.schemas import (
    AttackChainOut,
    AttackChainStep,
    CveOut,
    PageMeta,
    PaperOut,
    PocOut,
)
from shared.db import session_scope
from shared.models import (
    AffectedAsset,
    Asset,
    AttackChain,
    CveRecord,
    Paper,
    PaperCve,
    Poc,
    PocCve,
)


def _cve_out(row: CveRecord) -> CveOut:
    return CveOut(
        cve_id=row.cve_id,
        title=row.title,
        description=row.description or "",
        published_at=row.published_at,
        cvss_score=float(row.cvss_score) if row.cvss_score is not None else None,
        cvss_vector=row.cvss_vector,
        severity=row.severity,
        vendors=list(row.vendors or []),
        products=list(row.products or []),
        exploit_maturity=row.exploit_maturity,
        kev_listed=bool(row.kev_listed),
        ai_security_category=row.ai_security_category,
        poc_count=row.poc_count,
        paper_count=row.paper_count,
        doc_count=row.doc_count,
        fixed_versions=list(row.fixed_versions or []),
    )


async def list_cves(
    *,
    page: int = 1,
    page_size: int = 20,
    severity: str | None = None,
    ai_security_only: bool = False,
    q: str | None = None,
    kev_only: bool = False,
    has_poc: bool = False,
) -> tuple[list[CveOut], PageMeta]:
    page = max(1, page)
    page_size = min(max(1, page_size), 200)

    stmt = select(CveRecord)
    count_stmt = select(func.count()).select_from(CveRecord)
    conditions = []
    if severity:
        conditions.append(CveRecord.severity == severity)
    if ai_security_only:
        conditions.append(CveRecord.ai_security_category.notin_(["none"]))
    if kev_only:
        conditions.append(CveRecord.kev_listed.is_(True))
    if has_poc:
        conditions.append(CveRecord.poc_count > 0)
    if q:
        pattern = f"%{q}%"
        conditions.append(
            or_(CveRecord.cve_id.ilike(pattern), CveRecord.description.ilike(pattern))
        )
    for cond in conditions:
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)

    stmt = (
        stmt.order_by(CveRecord.cvss_score.desc().nullslast(), CveRecord.published_at.desc().nullslast())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    async with session_scope() as session:
        rows = (await session.execute(stmt)).scalars().all()
        total = int((await session.execute(count_stmt)).scalar() or 0)
    return [_cve_out(r) for r in rows], PageMeta(
        page=page, page_size=page_size, total=total, has_next=page * page_size < total
    )


async def get_cve(cve_id: str) -> CveOut | None:
    async with session_scope() as session:
        row = (
            await session.execute(select(CveRecord).where(CveRecord.cve_id == cve_id.upper()))
        ).scalar_one_or_none()
    return _cve_out(row) if row else None


async def get_cve_detail(cve_id: str) -> dict[str, Any] | None:
    """CVE + POC + 论文 + 受影响资产 + 攻击链，供详情页使用。"""
    cve_id = cve_id.upper()
    async with session_scope() as session:
        cve = (
            await session.execute(select(CveRecord).where(CveRecord.cve_id == cve_id))
        ).scalar_one_or_none()
        if not cve:
            return None

        pocs = (
            await session.execute(
                select(Poc)
                .join(PocCve, PocCve.poc_id == Poc.id)
                .where(PocCve.cve_id == cve_id)
                .order_by(Poc.stars.desc().nullslast())
                .limit(20)
            )
        ).scalars().all()

        papers = (
            await session.execute(
                select(Paper)
                .join(PaperCve, PaperCve.paper_id == Paper.id)
                .where(PaperCve.cve_id == cve_id)
                .limit(20)
            )
        ).scalars().all()

        assets = (
            await session.execute(
                select(Asset, AffectedAsset)
                .join(AffectedAsset, AffectedAsset.asset_id == Asset.id)
                .where(AffectedAsset.cve_id == cve_id)
            )
        ).all()

        chains = (
            await session.execute(select(AttackChain).where(AttackChain.cve_id == cve_id))
        ).scalars().all()

    return {
        "cve": _cve_out(cve).model_dump(),
        "pocs": [
            PocOut(
                id=p.id, url=p.url, title=p.title, repo_full_name=p.repo_full_name,
                language=p.language, stars=p.stars, weaponized=bool(p.weaponized),
                description=p.description,
            ).model_dump()
            for p in pocs
        ],
        "papers": [
            PaperOut(
                id=p.id, arxiv_id=p.arxiv_id, title=p.title, abstract=p.abstract,
                authors=list(p.authors or []), categories=list(p.categories or []),
                published_at=p.published_at, pdf_url=p.pdf_url,
            ).model_dump()
            for p in papers
        ],
        "assets": [
            {
                "asset_id": a.id, "name": a.name, "product": a.product, "version": a.version,
                "exposure": aa.exposure or a.exposure, "criticality": a.criticality,
                "match_type": aa.match_type,
            }
            for a, aa in assets
        ],
        "attack_chains": [_chain_out(c).model_dump() for c in chains],
    }


async def list_attack_chains(cve_id: str | None = None, limit: int = 20) -> list[AttackChainOut]:
    stmt = select(AttackChain)
    if cve_id:
        stmt = stmt.where(AttackChain.cve_id == cve_id.upper())
    stmt = stmt.order_by(AttackChain.generated_at.desc()).limit(limit)
    async with session_scope() as session:
        rows = (await session.execute(stmt)).scalars().all()
    return [_chain_out(c) for c in rows]


def _chain_out(row: AttackChain) -> AttackChainOut:
    steps = []
    for s in row.steps or []:
        try:
            steps.append(AttackChainStep(**s))
        except Exception:  # noqa: BLE001
            continue
    return AttackChainOut(
        id=row.id,
        cve_id=row.cve_id,
        title=row.title,
        summary=row.summary,
        severity=row.severity,
        confidence=float(row.confidence) if row.confidence is not None else None,
        steps=steps,
    )
