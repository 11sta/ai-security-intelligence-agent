from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI
from sqlalchemy import text

from app.api.dependencies import require_service_key
from app.api.events import router as events_router
from app.api.intelligence import router as intelligence_router
from app.api.jobs import router as jobs_router
from app.config import get_settings
from app.db import SessionLocal, engine
from app.source_registry import load_registry, synchronize_sources


@asynccontextmanager
async def lifespan(_: FastAPI):
    registry = load_registry(get_settings().source_registry_path)
    with SessionLocal.begin() as session:
        synchronize_sources(session, registry)
    yield


app = FastAPI(
    title="AI Security Intelligence Ingestion & Enrichment Service",
    version="0.1.0",
    description="A 模块：AI 安全情报采集与结构化富化服务。",
    lifespan=lifespan,
)

app.include_router(jobs_router, dependencies=[Depends(require_service_key)])
app.include_router(intelligence_router, dependencies=[Depends(require_service_key)])
app.include_router(events_router, dependencies=[Depends(require_service_key)])


@app.get("/healthz", tags=["system"])
def healthcheck() -> dict[str, str]:
    with engine.connect() as connection:
        connection.execute(text("SELECT 1"))
    return {"status": "ok"}
