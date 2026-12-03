"""Bounded isolated C indexing maintenance acceptance; never business deployment."""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import subprocess
import time
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def command_for(project: str, directory: Path, *args: str) -> list[str]:
    if re.fullmatch(r"ac-maint-[0-9a-f]{12}", project) is None:
        raise ValueError("generated acceptance project required")
    return [
        "docker",
        "compose",
        "--env-file",
        str(directory / "empty.env"),
        "-f",
        str(directory / "compose.json"),
        "-p",
        project,
        *args,
    ]


def acceptance_subnet(token: str) -> str:
    """Pinned /24 for this run, independent of the host's predefined pools.

    Retained stacks consume pool slots permanently, so a gate that asks the
    daemon to pick a subnet stops being reproducible. This range is test-only,
    not routed on the host and never used by a production stack.
    """
    if re.fullmatch(r"[0-9a-f]{12}", token) is None:
        raise ValueError("generated acceptance token required")
    return f"10.213.{int(token[0:2], 16)}.0/24"


def compose_config(*, image: str, pg_image: str, qdrant_image: str, token: str, password: str) -> dict:
    if any(re.fullmatch(r"sha256:[0-9a-f]{64}", value) is None for value in (image, pg_image, qdrant_image)):
        raise ValueError("exact local image identities required")
    if re.fullmatch(r"[0-9a-f]{12}", token) is None or re.fullmatch(r"[0-9a-f]{48}", password) is None:
        raise ValueError("generated acceptance token/password required")
    database = "ac_maintenance_" + token
    common = {
        "AC_MAINT_TOKEN": token,
        "AC_MAINT_TEST_ONLY": "1",
        "SQL_ECHO": "false",
        "QDRANT_URL": "http://qdrant:6333",
        "QDRANT_COLLECTION": database,
        "LLM_PROVIDERS": "",
        "EMBEDDING_BACKEND": "none",
        "RERANK_BACKEND": "none",
        "DEEPSEEK_API_KEY": "",
        "DASHSCOPE_API_KEY": "",
        "ZHIPU_API_KEY": "",
        "OPENAI_API_KEY": "",
        "EMBEDDING_API_KEY": "",
        "INDEXER_INTERVAL_SECONDS": "86400",
        "LOG_LEVEL": "WARNING",
    }
    writer = f"postgresql+asyncpg://ac_writer:{password}@postgres:5432/{database}"
    indexer = f"postgresql+asyncpg://ac_indexer:{password}@postgres:5432/{database}"
    return {
        "services": {
            "postgres": {
                "image": pg_image,
                "pull_policy": "never",
                "environment": {
                    "POSTGRES_USER": "ac_admin",
                    "POSTGRES_PASSWORD": password,
                    "POSTGRES_DB": database,
                    "TZ": "UTC",
                },
                "volumes": ["pg_data:/var/lib/postgresql/data"],
                "healthcheck": {
                    "test": ["CMD-SHELL", f"pg_isready -U ac_admin -d {database}"],
                    "interval": "1s",
                    "timeout": "2s",
                    "retries": 30,
                },
            },
            "qdrant": {
                "image": qdrant_image,
                "pull_policy": "never",
                "volumes": ["qdrant_data:/qdrant/storage"],
                "healthcheck": {
                    "test": ["CMD-SHELL", "bash -c ':> /dev/tcp/127.0.0.1/6333'"],
                    "interval": "1s",
                    "timeout": "2s",
                    "retries": 30,
                },
            },
            "api": {
                "image": image,
                "pull_policy": "never",
                "environment": {**common, "DATABASE_URL": indexer},
                "command": ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"],
                "healthcheck": {
                    "test": [
                        "CMD",
                        "python",
                        "-c",
                        "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz',timeout=2)",
                    ],
                    "interval": "1s",
                    "timeout": "3s",
                    "retries": 30,
                },
            },
            "tool": {
                "image": image,
                "pull_policy": "never",
                "environment": {**common, "DATABASE_URL": writer},
                "profiles": ["manual"],
                "volumes": ["evidence:/evidence"],
                "command": ["python", "-I", "/opt/acceptance/check_index_window.py"],
            },
        },
        "networks": {
            "default": {"internal": True, "ipam": {"config": [{"subnet": acceptance_subnet(token)}]}}
        },
        "volumes": {"pg_data": {}, "qdrant_data": {}, "evidence": {}},
    }


def run_acceptance(*, image: str, expected_image_id: str) -> dict[str, Any]:
    if not image or image.startswith("-") or re.fullmatch(r"sha256:[0-9a-f]{64}", expected_image_id) is None:
        raise ValueError("explicit current C image and full expected ID required")
    token = uuid.uuid4().hex[:12]
    project = "ac-maint-" + token
    directory = ROOT / "data/test-tmp" / project
    directory.mkdir(parents=True, exist_ok=False)
    password = secrets.token_hex(24)
    started = time.monotonic()
    records: list[dict] = []

    def run(name: str, command: list[str], timeout: int) -> str:
        # No business environment is forwarded to Compose; the JSON fixes all inputs.
        environment = {
            key: value
            for key, value in os.environ.items()
            if key.upper()
            in {
                "PATH",
                "SYSTEMROOT",
                "WINDIR",
                "COMSPEC",
                "PATHEXT",
                "TEMP",
                "TMP",
                "USERPROFILE",
                "APPDATA",
                "LOCALAPPDATA",
                "PROGRAMFILES",
                "PROGRAMW6432",
                "PROGRAMDATA",
                "ALLUSERSPROFILE",
                "HOMEDRIVE",
                "HOMEPATH",
                "DOCKER_CONTEXT",
                "DOCKER_HOST",
            }
        }
        began = time.monotonic()
        try:
            result = subprocess.run(
                command, cwd=directory, env=environment, capture_output=True, timeout=timeout, check=False
            )
        except subprocess.TimeoutExpired as exc:
            for suffix, value in (("stdout", exc.stdout or b""), ("stderr", exc.stderr or b"")):
                (directory / f"{name}.{suffix}").write_text(
                    value.decode("utf-8", "replace").replace(password, "[REDACTED]"), encoding="utf-8"
                )
            records.append({"name": name, "exit": None, "state": "TIMEOUT"})
            raise RuntimeError("acceptance timed out; preserve stack") from None
        output = result.stdout.decode("utf-8", "replace")
        for suffix, value in (("stdout", result.stdout), ("stderr", result.stderr)):
            (directory / f"{name}.{suffix}").write_text(
                value.decode("utf-8", "replace").replace(password, "[REDACTED]"), encoding="utf-8"
            )
        records.append(
            {
                "name": name,
                "command": command,
                "exit": result.returncode,
                "seconds": round(time.monotonic() - began, 2),
            }
        )
        if result.returncode:
            raise RuntimeError("acceptance stage failed: " + name)
        return output

    def compose(name: str, *args: str, timeout: int = 45) -> str:
        return run(name, command_for(project, directory, *args), timeout)

    def stage(mode: str) -> None:
        compose(
            mode,
            "run",
            "--rm",
            "--no-deps",
            "-T",
            "tool",
            "python",
            "-I",
            "/opt/acceptance/check_index_window.py",
            mode,
            timeout=55,
        )

    state = "FAILED_RETAINED"
    try:
        actual = run("image", ["docker", "image", "inspect", image, "--format", "{{.Id}}"], 15).strip()
        if actual != expected_image_id:
            raise ValueError("current C image identity differs")
        pg = run(
            "pg-image", ["docker", "image", "inspect", "postgres:16-alpine", "--format", "{{.Id}}"], 15
        ).strip()
        qdrant = run(
            "qdrant-image", ["docker", "image", "inspect", "qdrant/qdrant:v1.12.4", "--format", "{{.Id}}"], 15
        ).strip()
        (directory / "empty.env").write_text("", encoding="utf-8")
        (directory / "compose.json").write_text(
            json.dumps(
                compose_config(image=actual, pg_image=pg, qdrant_image=qdrant, token=token, password=password)
            ),
            encoding="utf-8",
        )
        compose(
            "dependencies", "up", "-d", "--no-build", "--wait", "--wait-timeout", "35", "postgres", "qdrant"
        )
        stage("setup")
        compose("open-initial", "up", "-d", "--no-build", "--wait", "--wait-timeout", "35", "api")
        container = compose("api-id", "ps", "-q", "api", timeout=15).strip()
        inspected = run("api-image", ["docker", "inspect", container, "--format", "{{.Image}}"], 15).strip()
        if inspected != actual:
            raise ValueError("actual C API image differs")
        stage("initial")
        compose("stop-api", "stop", "--timeout", "10", "api", timeout=25)
        running = run(
            "api-stopped", ["docker", "inspect", container, "--format", "{{.State.Running}}"], 15
        ).strip()
        if running != "false":
            raise RuntimeError("index/query process still running")
        for mode in ("update", "index-fault", "recover", "index", "verify"):
            stage(mode)
        # No finally-based resume: a failed check must leave queries stopped.
        compose("open-verified", "up", "-d", "--no-build", "--wait", "--wait-timeout", "35", "api")
        stage("opened")
        compose("remove-containers", "down", "--timeout", "10", timeout=35)
        state = "PASSED_VOLUMES_RETAINED"
    finally:
        report = {
            "state": state,
            "project": project,
            "image": expected_image_id,
            "seconds": round(time.monotonic() - started, 2),
            "commands": records,
            "evidence": str(directory),
            "synthetic": True,
            "llm_verified": False,
        }
        (directory / "result.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="store_true")
    parser.add_argument("--image")
    parser.add_argument("--image-id")
    args = parser.parse_args()
    if not args.run:
        print(json.dumps({"state": "CHECK_ONLY", "containers_started": False}))
        return 0
    result = run_acceptance(image=args.image or "", expected_image_id=args.image_id or "")
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
