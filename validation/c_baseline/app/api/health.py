"""健康检查。"""

from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import JSONResponse
from sqlalchemy import text

from app import __version__
from app.config import settings
from app.rag.qdrant_store import get_store
from shared.db import session_scope

router = APIRouter(tags=["health"])


@router.get("/healthz")
async def healthz() -> dict:
    return {"status": "ok", "version": __version__}


@router.get("/readyz")
async def readyz() -> JSONResponse:
    checks: dict[str, str] = {}

    try:
        async with session_scope() as session:
            await session.execute(text("SELECT 1"))
        checks["postgres"] = "ok"
    except Exception as exc:  # noqa: BLE001
        checks["postgres"] = f"error: {type(exc).__name__}"

    checks["qdrant"] = "ok" if await get_store().ping() else "error: unreachable"

    providers = [p["name"] for p in settings.available_providers]
    checks["llm"] = f"ok: {','.join(providers)}" if providers else "error: 未配置任何 provider"
    checks["embedding"] = settings.embedding_backend
    checks["rerank"] = settings.rerank_backend

    healthy = checks["postgres"] == "ok" and checks["qdrant"] == "ok"
    return JSONResponse(
        status_code=200 if healthy else 503,
        content={"status": "ok" if healthy else "degraded", "version": __version__, "checks": checks},
    )
