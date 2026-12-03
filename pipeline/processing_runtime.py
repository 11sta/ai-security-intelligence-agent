"""Explicit, bounded A processing service; never enable sources or C delivery."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

from pydantic import Field, model_validator
from sqlalchemy.exc import SQLAlchemyError

from pipeline.collect import local_directory, validate_target
from pipeline.contracts import FactModel
from pipeline.processing_scheduler import ProcessingSchedule, ProcessingScheduler


class ProcessingPlan(FactModel):
    schedules: tuple[ProcessingSchedule, ...] = Field(min_length=1, max_length=20)

    @model_validator(mode="after")
    def unique_sources(self) -> ProcessingPlan:
        if len({item.source_code for item in self.schedules}) != len(self.schedules):
            raise ValueError("duplicate processing source")
        return self


def _unique_object(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def load_plan(path: Path, *, workspace: Path, sha256: str) -> ProcessingPlan:
    workspace = workspace.resolve()
    root = workspace / "data/pipeline-config"
    if (
        not root.resolve().is_relative_to(workspace)
        or path.is_symlink()
        or not path.resolve().is_relative_to(root.resolve())
        or re.fullmatch(r"[A-Za-z0-9_-]+\.json", path.name) is None
        or re.fullmatch(r"[0-9a-f]{64}", sha256) is None
    ):
        raise ValueError("service-owned JSON and explicit configuration hash required")
    with path.open("rb") as stream:
        content = stream.read(100001)
    if len(content) > 100000 or hashlib.sha256(content).hexdigest() != sha256:
        raise ValueError("configuration hash/budget differs")
    plan = ProcessingPlan.model_validate(json.loads(content, object_pairs_hook=_unique_object))
    schedules = []
    for schedule in plan.schedules:
        values = schedule.model_dump()
        for key in ("raw_root", "repo_root"):
            values[key] = str(local_directory(workspace / values[key], workspace=workspace))
        schedules.append(ProcessingSchedule.model_validate(values))
    return ProcessingPlan(schedules=tuple(schedules))


async def run_service(
    plan: ProcessingPlan,
    *,
    workspace: Path,
    live: bool,
    write_local: bool,
    duration_seconds: int,
) -> int:
    if not live or not write_local:
        raise PermissionError("explicit live and local-write consent required")
    if not 60 <= duration_seconds <= 86400:
        raise ValueError("explicit service duration 60..86400 seconds required")
    enabled = [item for item in plan.schedules if item.enabled]
    if not enabled:
        raise ValueError("no enabled processing source")
    url = os.environ.get("A_PIPELINE_DATABASE_URL", "")
    for schedule in enabled:
        validate_target(url, schedule.database, schedule.role)
    scheduler = ProcessingScheduler(workspace, plan.schedules, live=live, write_local=write_local)
    await scheduler.serve(duration_seconds=duration_seconds)
    return 124  # Lifetime exhausted, not evidence of successful collection.


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--check", action="store_true")
    modes.add_argument("--validate-plan", action="store_true")
    modes.add_argument("--serve", action="store_true")
    parser.add_argument("--plan", type=Path)
    parser.add_argument("--plan-sha256")
    parser.add_argument("--duration-seconds", type=int)
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--write-local", action="store_true")
    args = parser.parse_args(argv)
    if args.check:
        if any(
            (
                args.plan,
                args.plan_sha256,
                args.duration_seconds is not None,
                args.live,
                args.write_local,
            )
        ):
            parser.error("--check cannot request execution or configuration loading")
        print(json.dumps({"mode": "controlled-a-processing", "service_started": False}))
        return 0
    if not args.plan or not args.plan_sha256:
        parser.error("explicit --plan and --plan-sha256 required")
    if args.validate_plan and any((args.live, args.write_local, args.duration_seconds is not None)):
        parser.error("plan validation is offline only")
    if args.serve and (not args.live or not args.write_local or args.duration_seconds is None):
        parser.error("explicit --live --write-local --duration-seconds required")
    try:
        workspace = Path.cwd()
        plan = load_plan(workspace / args.plan, workspace=workspace, sha256=args.plan_sha256)
        if args.validate_plan:
            print(
                json.dumps(
                    {
                        "status": "configuration-checked",
                        "service_started": False,
                        "source_admission_verified": False,
                        "enabled_count": sum(s.enabled for s in plan.schedules),
                    }
                )
            )
            return 0
        result = asyncio.run(
            run_service(
                plan,
                workspace=workspace,
                live=args.live,
                write_local=args.write_local,
                duration_seconds=args.duration_seconds,
            )
        )
        print(json.dumps({"status": "lifetime-ended", "outcome": "UNCONFIRMED", "human_quality": None}))
        return result
    except KeyboardInterrupt:
        print(json.dumps({"status": "interrupted", "outcome": "UNCONFIRMED"}))
        return 130
    except (OSError, ValueError, RuntimeError, SQLAlchemyError) as exc:
        print(json.dumps({"status": "paused", "error_type": type(exc).__name__}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
