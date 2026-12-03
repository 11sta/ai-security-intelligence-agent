"""Collect-job API: submit and inspect ingestion runs.

This is the A-module's controlled write surface. A client submits a *registered*
source code (never an arbitrary URL), and receives a job id whose status it can poll.

``POST /collect`` writes a ``queued`` IngestRun and then hands the job to the Celery
worker. The dispatch is best-effort: the queued row is the durable record, so if the
broker is unavailable the job simply waits (and can be re-dispatched) instead of the
request failing.
"""

from collections.abc import Iterator
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import SessionLocal
from app.models import IngestRun, Source
from app.tasks.collect import enqueue_source_job

router = APIRouter(prefix="/api/v1/jobs", tags=["jobs"])


class CollectRequest(BaseModel):
    source_code: str = Field(pattern=r"^[a-z0-9_]+$")


class CollectResponse(BaseModel):
    job_id: UUID
    source_code: str
    status: str


class JobStatusResponse(BaseModel):
    job_id: UUID
    source_code: str
    status: str
    records_fetched: int
    records_new: int
    records_duplicate: int
    records_quarantined: int
    records_failed: int
    error_type: str | None
    error_message: str | None


def _get_session() -> Iterator[Session]:
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


SessionDep = Annotated[Session, Depends(_get_session)]


@router.post("/collect", response_model=CollectResponse, status_code=202)
def submit_collect(request: CollectRequest, session: SessionDep) -> CollectResponse:
    source = session.scalar(select(Source).where(Source.code == request.source_code))
    if source is None:
        raise HTTPException(status_code=404, detail=f"unknown source: {request.source_code}")
    if not source.enabled:
        raise HTTPException(
            status_code=409,
            detail=f"source {request.source_code} is not enabled",
        )

    ingest_run = IngestRun(source_id=source.id, status="queued")
    session.add(ingest_run)
    session.commit()
    session.refresh(ingest_run)

    enqueue_source_job(str(ingest_run.id))

    return CollectResponse(
        job_id=ingest_run.id,
        source_code=source.code,
        status=ingest_run.status,
    )


@router.get("/{job_id}", response_model=JobStatusResponse)
def get_job(job_id: UUID, session: SessionDep) -> JobStatusResponse:
    ingest_run = session.get(IngestRun, job_id)
    if ingest_run is None:
        raise HTTPException(status_code=404, detail="job not found")
    source = session.get(Source, ingest_run.source_id)
    return JobStatusResponse(
        job_id=ingest_run.id,
        source_code=source.code if source else "",
        status=ingest_run.status,
        records_fetched=ingest_run.records_fetched,
        records_new=ingest_run.records_new,
        records_duplicate=ingest_run.records_duplicate,
        records_quarantined=ingest_run.records_quarantined,
        records_failed=ingest_run.records_failed,
        error_type=ingest_run.error_type,
        error_message=ingest_run.error_message,
    )
