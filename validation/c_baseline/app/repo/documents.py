"""文档 / 情报源读取。"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import func, or_, select

from app.schemas import DocumentOut, PageMeta, SourceOut
from shared.db import session_scope
from shared.models import Document, Source


def _to_out(doc: Document, source_name: str = "", include_body: bool = False) -> DocumentOut:
    return DocumentOut(
        id=doc.id,
        title=doc.title,
        summary=doc.summary,
        url=doc.url,
        doc_type=doc.doc_type,
        source_name=source_name or doc.source_id,
        lang=doc.lang,
        published_at=doc.published_at,
        ingested_at=doc.ingested_at,
        cve_ids=list(doc.cve_ids or []),
        vendors=list(doc.vendors or []),
        products=list(doc.products or []),
        severity=doc.severity,
        ai_security_category=doc.ai_security_category,
        ai_security_confidence=(
            float(doc.ai_security_confidence) if doc.ai_security_confidence is not None else None
        ),
        index_status=doc.index_status,
        chunk_count=doc.chunk_count,
        body_text=doc.body_text if include_body else None,
    )


async def list_documents(
    *,
    page: int = 1,
    page_size: int = 20,
    doc_type: str | None = None,
    ai_security_category: str | None = None,
    source_id: str | None = None,
    cve_id: str | None = None,
    q: str | None = None,
    published_after: datetime | None = None,
    index_status: str | None = None,
) -> tuple[list[DocumentOut], PageMeta]:
    page = max(1, page)
    page_size = min(max(1, page_size), 200)

    stmt = select(Document, Source.name).outerjoin(Source, Source.id == Document.source_id)
    count_stmt = select(func.count()).select_from(Document)

    conditions = []
    if doc_type:
        conditions.append(Document.doc_type == doc_type)
    if ai_security_category:
        conditions.append(Document.ai_security_category == ai_security_category)
    if source_id:
        conditions.append(Document.source_id == source_id)
    if index_status:
        conditions.append(Document.index_status == index_status)
    if cve_id:
        conditions.append(Document.cve_ids.any(cve_id))
    if published_after:
        conditions.append(Document.published_at >= published_after)
    if q:
        pattern = f"%{q}%"
        conditions.append(or_(Document.title.ilike(pattern), Document.summary.ilike(pattern)))

    for cond in conditions:
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)

    stmt = (
        stmt.order_by(Document.published_at.desc().nullslast(), Document.ingested_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )

    async with session_scope() as session:
        rows = (await session.execute(stmt)).all()
        total = int((await session.execute(count_stmt)).scalar() or 0)

    items = [_to_out(doc, name or "") for doc, name in rows]
    meta = PageMeta(
        page=page,
        page_size=page_size,
        total=total,
        has_next=page * page_size < total,
    )
    return items, meta


async def get_document(document_id: str, include_body: bool = True) -> DocumentOut | None:
    stmt = (
        select(Document, Source.name)
        .outerjoin(Source, Source.id == Document.source_id)
        .where(Document.id == document_id)
    )
    async with session_scope() as session:
        row = (await session.execute(stmt)).first()
    if not row:
        return None
    doc, name = row
    return _to_out(doc, name or "", include_body=include_body)


async def list_sources() -> list[SourceOut]:
    async with session_scope() as session:
        rows = (await session.execute(select(Source).order_by(Source.category, Source.name))).scalars().all()
    return [
        SourceOut(
            id=s.id,
            name=s.name,
            kind=s.kind,
            category=s.category,
            enabled=s.enabled,
            last_run_at=s.last_run_at,
            last_status=s.last_status,
            consecutive_failures=s.consecutive_failures,
            doc_count=s.doc_count,
        )
        for s in rows
    ]
