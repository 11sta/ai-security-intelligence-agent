"""Opt-in A processing scheduler; each bounded child uses the existing local CLI."""

from __future__ import annotations

import asyncio
import importlib
import json
import logging
import sys
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from pydantic import Field, model_validator

from pipeline.collect import local_directory
from pipeline.contracts import FactModel
from pipeline.delivery import DeliveryJob, _verify_quality
from pipeline.sources.registry import CNA_POSTPROCESS_SOURCES
from pipeline.storage import EvidenceStore

logger = logging.getLogger(__name__)

# Only locally defined CLI failures may enter a diagnostic receipt. Never retain
# arbitrary exception messages, raw stdout, SQL parameters or upstream input.
_CHILD_ERROR_TYPES = frozenset(
    {
        "IngestionBusyError",
        "PermissionError",
        "ValueError",
        "RuntimeError",
        "OSError",
        "TimeoutError",
        "SQLAlchemyError",
    }
)


class ProcessingChildError(RuntimeError):
    """Fixed public message plus an optional allow-listed local error type."""

    def __init__(self, error_type: object = None) -> None:
        super().__init__("A child did not complete; no implicit retry")
        self.child_error_type = (
            error_type if isinstance(error_type, str) and error_type in _CHILD_ERROR_TYPES else None
        )


class ProcessingSchedule(FactModel):
    source_code: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$")
    database: str = Field(min_length=1, max_length=100)
    role: str = Field(min_length=1, max_length=100)
    raw_root: str = Field(min_length=1, max_length=512)
    repo_root: str = Field(min_length=1, max_length=512)
    interval_seconds: int = Field(ge=600, le=604800)
    timeout_seconds: int = Field(default=180, ge=10, le=300)
    enabled: bool = False
    quality_cna_source: Literal["cve_project"] | None = None

    @model_validator(mode="after")
    def bounded_quality_source(self) -> ProcessingSchedule:
        if self.quality_cna_source is not None and self.source_code not in CNA_POSTPROCESS_SOURCES:
            raise ValueError("quality postprocessing requires a supported publisher")
        if self.quality_cna_source is not None and self.timeout_seconds != 300:
            raise ValueError("CNA quality postprocessing requires the bounded 300-second child timeout")
        return self


class ProcessingScheduler:
    """No startup or DB work in the constructor; schedule is explicit and bounded.

    Enabled/ready/sample admission and exact local target/role checks are applied
    again by each CLI child. Failed/timed-out/cancelled work pauses this source;
    no retries, stale lease recovery or automatic C delivery permit.
    """

    def __init__(
        self,
        workspace: Path,
        schedules: tuple[ProcessingSchedule, ...],
        *,
        live: bool = False,
        write_local: bool = False,
    ) -> None:
        if not live or not write_local:
            raise PermissionError("explicit processing schedule consent required")
        if len(schedules) > 20 or len({s.source_code for s in schedules}) != len(schedules):
            raise ValueError("at most 20 unique scheduled sources required")
        self.store = EvidenceStore(workspace)
        # The runner intentionally uses one non-blocking PostgreSQL writer gate.
        # Queue this service's children before they start transactions/discovery;
        # keep the PG gate for other processes. Waiting owns no DB connection.
        self._processing_lock = asyncio.Lock()
        self._queue_budget_seconds = sum(item.timeout_seconds + 5 for item in schedules if item.enabled)
        scheduler_type = importlib.import_module("apscheduler.schedulers.asyncio").AsyncIOScheduler
        self.scheduler: Any = scheduler_type(
            job_defaults={"coalesce": True, "max_instances": 1, "misfire_grace_time": 30}
        )
        for schedule in schedules:
            local_directory(Path(schedule.raw_root), workspace=workspace)
            local_directory(Path(schedule.repo_root), workspace=workspace)
            if schedule.enabled:
                self.scheduler.add_job(
                    self._run,
                    "interval",
                    id=schedule.source_code,
                    seconds=schedule.interval_seconds,
                    args=[schedule],
                )

    async def serve(self, *, duration_seconds: int) -> None:
        if not 60 <= duration_seconds <= 86400:
            raise ValueError("explicit service duration 60..86400 seconds required")
        if not self.scheduler.get_jobs():
            raise ValueError("no enabled processing schedule")
        self.scheduler.start()
        try:
            await asyncio.sleep(duration_seconds)
        finally:
            self.scheduler.shutdown(wait=False)

    async def _run(self, schedule: ProcessingSchedule) -> None:
        batch = "period-" + uuid4().hex
        try:
            # Total queue + execution is bounded by one complete enabled round.
            # Each child retains its own smaller timeout and kill-on-cancel path.
            async with asyncio.timeout(self._queue_budget_seconds):
                async with self._processing_lock:
                    response = await self._child(schedule, batch)
                    if response.get("status") != "completed":
                        raise RuntimeError("A cycle failed; source paused")
                    relative, digest = response["receipt"], response["receipt_sha256"]
                    receipt = json.loads(self.store.read_review(relative, digest))
                    if (
                        receipt.get("batch") != batch
                        or receipt.get("source_code") != schedule.source_code
                        or receipt.get("target_sha256") != response.get("target_sha256")
                        or receipt.get("outcome") != "A_TRANSACTION_COMMITTED"
                        or receipt.get("result", {}).get("status") != "completed"
                    ):
                        raise ValueError("child receipt identity/state differs")
                    if schedule.quality_cna_source is not None:
                        quality = response.get("quality")
                        if not isinstance(quality, dict):
                            raise ValueError("quality postprocessing receipt required")
                        saved = json.loads(
                            self.store.read_review(quality["receipt"], quality["receipt_sha256"])
                        )
                        if (
                            saved.get("cycle_sha256") != digest
                            or saved.get("cycle_receipt") != relative
                            or saved.get("target_sha256") != response["target_sha256"]
                            or saved.get("source_code") != schedule.source_code
                            or saved.get("human_quality") is not None
                            or saved.get("c_written") is not False
                            or saved.get("state") not in {"QUALITY_JOB_READY", "NO_NEW_DATA"}
                            or saved.get("state") != quality.get("state")
                        ):
                            raise ValueError("quality stage incomplete; committed A cycle retained")
                        if saved["state"] == "NO_NEW_DATA":
                            if not receipt.get("result", {}).get("successful_noop"):
                                raise ValueError("empty quality result without a successful cycle no-op")
                            if "job" in saved or "job_sha256" in saved:
                                raise ValueError("no-new-data receipt cannot claim a quality Job")
                        else:
                            job = DeliveryJob.model_validate_json(
                                self.store.read_review(saved["job"], saved["job_sha256"])
                            )
                            if job.batch.source.id != schedule.source_code or job.quality_gate is None:
                                raise ValueError("quality Job is not bound to this document source")
                            _verify_quality(self.store, job, required=True)
        except (Exception, asyncio.CancelledError) as exc:
            self.scheduler.pause_job(schedule.source_code)
            diagnostic = {}
            if isinstance(exc, ProcessingChildError) and exc.child_error_type is not None:
                diagnostic["child_error_type"] = exc.child_error_type
            self.store.write_json(
                f"cycles/{batch}.scheduler-paused.json",
                {
                    "source_code": schedule.source_code,
                    "outcome": "UNCONFIRMED",
                    "error_type": type(exc).__name__,
                    "human_quality": None,
                    "retry_requested": False,
                    **diagnostic,
                },
            )
            logger.warning("A source paused; source=%s error=%s", schedule.source_code, type(exc).__name__)
            if isinstance(exc, asyncio.CancelledError):
                raise

    async def _child(self, schedule: ProcessingSchedule, batch: str) -> dict[str, Any]:
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            "-m",
            "pipeline.collect",
            "--source",
            schedule.source_code,
            "--database",
            schedule.database,
            "--role",
            schedule.role,
            "--raw-root",
            schedule.raw_root,
            "--repo-root",
            schedule.repo_root,
            "--batch",
            batch,
            "--live",
            "--write-local",
            *(["--quality-cna-source", schedule.quality_cna_source] if schedule.quality_cna_source else []),
            cwd=self.store.workspace,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            output, _ = await asyncio.wait_for(process.communicate(), schedule.timeout_seconds)
        except (TimeoutError, asyncio.CancelledError):
            if process.returncode is None:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
            await asyncio.wait_for(process.wait(), timeout=5)
            raise
        if len(output) > 8192:
            raise ProcessingChildError()
        try:
            response = json.loads(output)
        except ValueError:
            raise ProcessingChildError() from None
        if process.returncode != 0:
            raise ProcessingChildError(response.get("error_type") if isinstance(response, dict) else None)
        if not isinstance(response, dict):
            raise TypeError("A child object response required")
        return response
