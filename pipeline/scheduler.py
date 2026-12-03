"""APScheduler 3 capture-only scheduling; explicitly configured, never auto-started.

Each source failure pauses its job and retains the lease/attempt. No retry, silent
stale-lock recovery or DB writes. Process limits bound DNS and parser waits too.
"""

from __future__ import annotations

import asyncio
import importlib
import json
import logging
import re
import sys
import time
from importlib.metadata import version
from pathlib import Path

from pydantic import Field, model_validator

from pipeline.contracts import FactModel
from pipeline.review import audit_receipt
from pipeline.sources.registry import SOURCES
from pipeline.storage import EvidenceStore

logger = logging.getLogger(__name__)


class Schedule(FactModel):
    source_id: str
    interval_seconds: int = Field(ge=600, le=604800)
    enabled: bool = False
    ready: bool = False
    sample_validated: bool = False
    validated_receipt_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    validated_receipt: str | None = Field(default=None, min_length=1, max_length=512)
    epss_ids: tuple[str, ...] = Field(default=(), max_length=10000)

    @model_validator(mode="after")
    def eligibility(self) -> Schedule:
        source = SOURCES.get(self.source_id)
        if source is None:
            raise ValueError("unknown scheduled source")
        if any(re.fullmatch(r"CVE-\d{4}-\d{4,}", item) is None for item in self.epss_ids):
            raise ValueError("invalid EPSS scope")
        if self.enabled and (
            not self.ready
            or not self.sample_validated
            or not self.validated_receipt_sha256
            or not self.validated_receipt
            or source.parser.startswith("unvalidated_")
        ):
            raise ValueError("enabled requires ready + retained validated sample")
        if self.enabled and source.parser == "epss" and not self.epss_ids:
            raise ValueError("EPSS scheduling requires local CVE scope")
        return self


class CaptureScheduler:
    def __init__(self, workspace: Path, schedules: tuple[Schedule, ...], *, live: bool = False):
        if not live:
            raise PermissionError("scheduler requires explicit capture-only network consent")
        if not version("APScheduler").startswith("3."):
            raise RuntimeError("APScheduler 3 required; do not silently accept incompatible APIs")
        if len({item.source_id for item in schedules}) != len(schedules):
            raise ValueError("duplicate scheduled source")
        self.store = EvidenceStore(workspace)
        scheduler_type = importlib.import_module("apscheduler.schedulers.asyncio").AsyncIOScheduler
        self.scheduler = scheduler_type(
            job_defaults={
                "coalesce": True,
                "max_instances": 1,
                "misfire_grace_time": 30,
            }
        )
        for schedule in schedules:
            if schedule.enabled:
                if schedule.validated_receipt is None or schedule.validated_receipt_sha256 is None:
                    raise ValueError("validated sample reference required")
                sample = audit_receipt(
                    self.store,
                    relative=schedule.validated_receipt,
                    receipt_sha256=schedule.validated_receipt_sha256,
                    epss_ids=frozenset(schedule.epss_ids)
                    if SOURCES[schedule.source_id].parser == "epss"
                    else None,
                )
                if sample["source_id"] != schedule.source_id:
                    raise ValueError("validated sample belongs to a different source")
                self.scheduler.add_job(
                    self._run,
                    "interval",
                    id=schedule.source_id,
                    seconds=schedule.interval_seconds,
                    args=[schedule],
                )

    def start(self) -> None:
        if not self.scheduler.get_jobs():
            raise ValueError("no enabled validated source; automatic work disabled")
        self.scheduler.start()

    def shutdown(self) -> None:
        self.scheduler.shutdown(wait=False)

    async def _run(self, schedule: Schedule) -> None:
        lease = f"leases/{schedule.source_id}.lock"
        try:
            path = self.store.write_json(lease, {"status": "running", "source": schedule.source_id})
        except FileExistsError:
            self.scheduler.pause_job(schedule.source_id)
            logger.warning("source paused: existing lease; source=%s", schedule.source_id)
            return
        window = int(time.time()) // schedule.interval_seconds
        batch = f"schedule-{schedule.source_id}-{window}"
        try:
            response = await self._child(
                [
                    "--capture-source",
                    schedule.source_id,
                    "--batch",
                    batch,
                    "--live",
                ],
                timeout=45,
            )
            arguments = [
                "--receipt",
                response["receipt"],
                "--receipt-sha256",
                response["receipt_sha256"],
            ]
            for cve_id in schedule.epss_ids:
                arguments.extend(["--cve-id", cve_id])
            await self._child(arguments, timeout=30)
        except (ValueError, TypeError, KeyError, OSError, TimeoutError, RuntimeError) as exc:
            self.scheduler.pause_job(schedule.source_id)
            self.store.write_json(
                f"{batch}/{schedule.source_id}.scheduler-paused.json",
                {
                    "status": "paused",
                    "error_type": type(exc).__name__,
                    "source_id": schedule.source_id,
                    "database_written": False,
                },
            )
            logger.warning("source paused: %s; source=%s", type(exc).__name__, schedule.source_id)
            return  # Lease/attempt retained; human recovery, never polling/retrying.
        # Only our successfully owned lease is removed. Successful receipt and
        # raw/processed evidence survive; no manual approvals are generated.
        path.unlink()

    async def _child(self, arguments: list[str], *, timeout: int) -> dict:
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            "-m",
            "pipeline.worker",
            *arguments,
            cwd=self.store.workspace,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            output, _ = await asyncio.wait_for(process.communicate(), timeout=timeout)
        except (TimeoutError, asyncio.CancelledError):
            # A timeout does not prove the collection succeeded/failed. Terminate
            # this owned child and keep all state for later terminal inspection.
            if process.returncode is None:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
            await asyncio.wait_for(process.wait(), timeout=5)
            raise
        if process.returncode != 0 or len(output) > 8192:
            raise RuntimeError("pipeline child paused/nonzero; no implicit retry")
        response = json.loads(output)
        if not isinstance(response, dict):
            raise TypeError("invalid pipeline child response")
        return response
