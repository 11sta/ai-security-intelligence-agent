"""数据浏览器与会话管理接口。

除 DELETE /sessions/{thread_id}（删除会话）外均为 GET、只读；
表名/列名在代码内写死（白名单），不接受原始 SQL。
"""

from __future__ import annotations

from fastapi import APIRouter, Query

from app.repo import browser as browser_repo

router = APIRouter(prefix="/api", tags=["intel"])


@router.get("/sessions", summary="会话列表（按 thread_id 分组）")
async def list_sessions(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=200),
    q: str | None = None,
) -> dict:
    items, meta = await browser_repo.list_sessions(page=page, page_size=page_size, q=q)
    return {"items": [i.model_dump(mode="json") for i in items], "meta": meta.model_dump()}


@router.get("/sessions/{thread_id}", summary="某会话的全部轮次")
async def get_session(thread_id: str) -> dict:
    runs = await browser_repo.list_session_runs(thread_id)
    return {"thread_id": thread_id, "items": runs}


@router.delete("/sessions/{thread_id}", summary="删除某条会话（全部轮次）")
async def remove_session(thread_id: str) -> dict:
    deleted = await browser_repo.delete_session(thread_id)
    return {"thread_id": thread_id, "deleted": deleted}


@router.get("/chunks", summary="知识块列表")
async def list_chunks(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=200),
    document_id: str | None = None,
    q: str | None = None,
) -> dict:
    items, meta = await browser_repo.list_chunks(page=page, page_size=page_size, document_id=document_id, q=q)
    return {"items": [i.model_dump(mode="json") for i in items], "meta": meta.model_dump()}


@router.get("/pocs", summary="POC 列表")
async def list_pocs(
    page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=200), q: str | None = None
) -> dict:
    items, meta = await browser_repo.list_pocs(page=page, page_size=page_size, q=q)
    return {"items": [i.model_dump(mode="json") for i in items], "meta": meta.model_dump()}


@router.get("/papers", summary="论文列表")
async def list_papers(
    page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=200), q: str | None = None
) -> dict:
    items, meta = await browser_repo.list_papers(page=page, page_size=page_size, q=q)
    return {"items": [i.model_dump(mode="json") for i in items], "meta": meta.model_dump()}


@router.get("/assets", summary="资产列表")
async def list_assets(
    page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=200), q: str | None = None
) -> dict:
    items, meta = await browser_repo.list_assets(page=page, page_size=page_size, q=q)
    return {"items": [i.model_dump(mode="json") for i in items], "meta": meta.model_dump()}


@router.get("/affected-assets", summary="受影响资产列表")
async def list_affected_assets(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=200),
    cve_id: str | None = None,
    q: str | None = None,
) -> dict:
    items, meta = await browser_repo.list_affected_assets(page=page, page_size=page_size, cve_id=cve_id, q=q)
    return {"items": [i.model_dump(mode="json") for i in items], "meta": meta.model_dump()}


@router.get("/feedback", summary="反馈列表")
async def list_feedback(
    page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=200), q: str | None = None
) -> dict:
    items, meta = await browser_repo.list_feedback(page=page, page_size=page_size, q=q)
    return {"items": [i.model_dump(mode="json") for i in items], "meta": meta.model_dump()}
