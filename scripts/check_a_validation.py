"""Run the complete original A suite in an isolated process, never a C database."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVICE = ROOT / "validation/a_service"
_RUNTIME_ENV = (
    "PATH",
    "SystemRoot",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    # Docker Desktop discovers CLI plugins below these Windows system paths.
    # These are directory locations, not application credentials.
    "ProgramFiles",
    "ProgramW6432",
    "ProgramData",
    "ALLUSERSPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
)
_E2E_ENV = (
    "RUN_CONTAINER_E2E",
    "A_E2E_IMAGE",
    "A_E2E_EXPECTED_IMAGE_ID",
    "A_E2E_REAL_ARTIFACT_DIR",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
)


_PLAIN_TIMEOUT = 900
# Calibration raised from 360 after the Git-timeout fixture repairs: the repaired
# suite now runs its full body under load (~500-700s observed), so 360s always
# killed it mid-run. The cap stays explicit and bounded; assertions unchanged.
# Container opt-in starts real Docker stacks (PG/Qdrant/api) inside the child, so
# the same suite legitimately costs about the same or more. The cap stays explicit
# and bounded; the plain (non-container) cap is unchanged.
_CONTAINER_TIMEOUT = 900


def timeout_limit() -> int:
    """Bound depends on mode; container opt-in is opt-in only, never a silent default."""
    return _CONTAINER_TIMEOUT if os.environ.get("RUN_CONTAINER_E2E") == "1" else _PLAIN_TIMEOUT


def run_validation(*, timeout: int | None = None) -> dict:
    """Each invocation has new evidence; timeout/failure never triggers a retry."""
    limit = timeout_limit()
    if timeout is None:
        timeout = limit
    if not 1 <= timeout <= limit:
        raise ValueError(f"validation timeout must be between 1 and {limit} seconds")
    # Keep raw filenames and pip's nested wheel paths below Windows path limits.
    run_id = "a-" + uuid.uuid4().hex[:12]
    evidence = ROOT / "data/test-tmp" / run_id
    evidence.mkdir(parents=True, exist_ok=False)
    env = {name: os.environ[name] for name in (*_RUNTIME_ENV, *_E2E_ENV) if name in os.environ}
    env.update(
        DATABASE_URL="sqlite://",
        REDIS_URL="redis://127.0.0.1:1/0",
        ENVIRONMENT="test",
        ALLOW_ANONYMOUS_API="false",
        PYTHONPATH=str(ROOT),
        PYTHONIOENCODING="utf-8",
        PIP_CACHE_DIR=str(evidence / "pip-cache"),
    )
    command = [
        sys.executable,
        "-m",
        "pytest",
        "-q",
        "-s",
        f"--basetemp={evidence / 'tmp'}",
        f"--junitxml={evidence / 'junit.xml'}",
    ]
    report = {
        "command": command,
        "cwd": str(SERVICE),
        "python": sys.version,
        "timeout_seconds": timeout,
        "timeout_limit": limit,
        "container_e2e": os.environ.get("RUN_CONTAINER_E2E") == "1",
    }
    try:
        result = subprocess.run(
            command, cwd=SERVICE, env=env, capture_output=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired as exc:
        (evidence / "stdout.txt").write_bytes(exc.stdout or b"")
        (evidence / "stderr.txt").write_bytes(exc.stderr or b"")
        report.update(status="timeout", exit_code=None)
        (evidence / "result.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        raise RuntimeError(f"A validation timed out; evidence retained at {evidence}") from exc
    (evidence / "stdout.txt").write_bytes(result.stdout)
    (evidence / "stderr.txt").write_bytes(result.stderr)
    report.update(status="passed" if result.returncode == 0 else "failed", exit_code=result.returncode)
    (evidence / "result.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    if result.returncode:
        raise RuntimeError(f"A validation exit={result.returncode}; evidence retained at {evidence}")
    report["evidence"] = str(evidence)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="store_true", help="explicitly run the complete A suite")
    args = parser.parse_args()
    if not args.run:
        parser.error("explicit --run required; no tests or services were started")
    print(json.dumps(run_validation(), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
