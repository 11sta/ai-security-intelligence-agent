"""FastAPI 应用入口。

启动流程：日志 → 建表 → 初始化 Qdrant 集合 → 编译 LangGraph → 启动索引调度器。
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager
from importlib import import_module
from typing import Protocol, runtime_checkable

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import __version__
from app.api import browser_router, health_router, intel_router, qa_router, search_router
from app.config import settings
from app.logging import logger, setup_logging
from app.rag.embedding import close_embedder
from app.rag.indexer import get_indexer
from app.rag.qdrant_store import close_store, get_store
from app.runtime import get_runtime, shutdown_runtime
from shared.db import create_all, dispose_engine


@runtime_checkable
class _IndexScheduler(Protocol):
    def add_job(
        self,
        func: Callable[[], Awaitable[None]],
        trigger: str,
        *,
        seconds: int,
        id: str,
        max_instances: int,
        coalesce: bool,
        replace_existing: bool,
    ) -> object: ...

    def start(self) -> None: ...

    def shutdown(self, *, wait: bool) -> None: ...


# APScheduler 3 has no type metadata. Validate the narrow interface actually used
# here, retaining its real scheduler instance rather than disabling type checking.
_scheduler_candidate: object = import_module("apscheduler.schedulers.asyncio").AsyncIOScheduler()
if not isinstance(_scheduler_candidate, _IndexScheduler):
    raise TypeError("APScheduler does not implement the required scheduler interface")
scheduler = _scheduler_candidate


async def _index_tick() -> None:
    """周期性把采集流水线写入的 pending 文档转成向量索引。"""
    try:
        result = await get_indexer().index_pending()
        if result.get("scanned"):
            logger.info(f"[scheduler] 索引轮次: {result}")
    except Exception as exc:  # noqa: BLE001
        logger.error(f"[scheduler] 索引任务异常（下一轮会重试）: {exc}")


@asynccontextmanager
async def lifespan(app: FastAPI):
    setup_logging()
    logger.info(f"启动 AI 安全知识情报系统 v{__version__}（env={settings.env}）")

    try:
        await create_all()
        logger.info("PostgreSQL 表已就绪")
    except Exception as exc:  # noqa: BLE001
        logger.error(f"建表失败（PostgreSQL 是否已启动？）: {exc}")

    try:
        await get_store().ensure_collection()
    except Exception as exc:  # noqa: BLE001
        logger.error(f"Qdrant 初始化失败（检索将降级为数据库关键词检索）: {exc}")

    try:
        get_runtime()
        providers = [p["name"] for p in settings.available_providers]
        logger.info(f"LangGraph 已编译；可用 LLM provider: {providers or '无（请配置 .env）'}")
        logger.info(f"Embedding 后端: {settings.embedding_backend} | 重排后端: {settings.rerank_backend}")
    except Exception as exc:  # noqa: BLE001
        logger.exception(f"图编译失败: {exc}")

    scheduler.add_job(
        _index_tick,
        "interval",
        seconds=settings.indexer_interval_seconds,
        id="indexer",
        max_instances=1,
        coalesce=True,
        replace_existing=True,
    )
    scheduler.start()
    logger.info(f"索引调度器已启动（每 {settings.indexer_interval_seconds}s 扫描 pending 文档）")

    yield

    logger.info("正在关闭服务…")
    try:
        scheduler.shutdown(wait=False)
    except Exception:  # noqa: BLE001
        pass
    await shutdown_runtime()
    await close_embedder()
    await close_store()
    await dispose_engine()
    logger.info("已关闭")


app = FastAPI(
    title="智能体驱动的 AI 安全知识情报系统",
    description="情报监测 / 情报富化 / 情报问答 —— 多智能体知识情报系统",
    version=__version__,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(health_router)
app.include_router(qa_router)
app.include_router(search_router)
app.include_router(intel_router)
app.include_router(browser_router)


@app.get("/", tags=["meta"], summary="服务信息")
async def root() -> dict:
    return {
        "name": "ai-sec-intel",
        "version": __version__,
        "docs": "/docs",
        "endpoints": {
            "问答": "POST /api/qa , POST /api/qa/stream",
            "检索": "POST /api/search",
            "情报": "GET /api/documents , GET /api/cves , GET /api/stats",
            "运维": "GET /api/index/status , POST /api/admin/index",
        },
    }
