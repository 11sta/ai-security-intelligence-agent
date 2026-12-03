"""Explicit bounded capture-only service, configured from a service-owned file."""

from __future__ import annotations

import asyncio
import re
import signal
from pathlib import Path

from pydantic import Field

from pipeline.contracts import FactModel
from pipeline.scheduler import CaptureScheduler, Schedule


class RuntimePlan(FactModel):
    schedules: tuple[Schedule, ...] = Field(max_length=20)


def load_plan(path: Path, *, workspace: Path) -> RuntimePlan:
    root = workspace.resolve() / "data/pipeline-config"
    if (
        not root.resolve().is_relative_to(workspace.resolve())
        or path.is_symlink()
        or not path.resolve().is_relative_to(root.resolve())
        or re.fullmatch(r"[a-zA-Z0-9_-]+\.json", path.name) is None
    ):
        raise ValueError("schedule config must be a service-owned JSON in data/pipeline-config")
    with path.open("rb") as stream:
        content = stream.read(100001)
    if len(content) > 100000:
        raise ValueError("schedule configuration exceeds budget")
    return RuntimePlan.model_validate_json(content)


async def run_service(plan: RuntimePlan, *, workspace: Path, live: bool, duration_seconds: int) -> int:
    if not 60 <= duration_seconds <= 86400:
        raise ValueError("service duration must be explicitly bounded to 60..86400 seconds")
    scheduler = CaptureScheduler(workspace, plan.schedules, live=live)
    stopped = asyncio.Event()
    loop = asyncio.get_running_loop()
    handlers = []
    for signum in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(signum, stopped.set)
            handlers.append(signum)
        except NotImplementedError:
            continue  # Windows asyncio.run still handles KeyboardInterrupt.
    started = False
    try:
        scheduler.start()
        started = True
        try:
            await asyncio.wait_for(stopped.wait(), timeout=duration_seconds)
            return 0
        except TimeoutError:
            return 124  # Bounded lifetime, not a collection failure/success.
    finally:
        if started:
            scheduler.shutdown()
        for signum in handlers:
            loop.remove_signal_handler(signum)
