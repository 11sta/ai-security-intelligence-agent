"""Opt-in release E2E on a unique stack; never write fixtures to the business DB.

One bounded startup, Redis completion wait and teardown. No Beat, external feeds,
host API port or shared business volumes. Failed stacks remain for diagnosis;
successful containers are removed but evidence volumes remain. No retries/polling.
"""

from __future__ import annotations

import os
import pathlib
import secrets
import subprocess
import uuid

import pytest

from pipeline.contract_verification import verify_shared
from validation_paths import PROJECT_ROOT

ROOT = pathlib.Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(
    os.environ.get("RUN_CONTAINER_E2E") != "1", reason="set RUN_CONTAINER_E2E=1 for isolated E2E"
)


def stack_subnet(project: str) -> str:
    """Pinned per-stack /24 from a test-only range, independent of host pools.

    Retained failed stacks permanently consume host pool slots, so relying on
    the daemon's predefined pools makes the gate non-reproducible. The subnet is
    derived from the unique project name (256 aligned slots) and the range is not
    routed on the host or used by any production stack. Docker rejects subnets
    whose host bits are set, so the /24 must be network-aligned.
    """
    token = project.rsplit("-", 1)[-1]
    assert len(token) == 32, "unique project token required"
    return f"10.213.{int(token[0:2], 16)}.0/24"


@pytest.fixture(scope="module")
def isolated_stack(request):
    project = "a-e2e-" + uuid.uuid4().hex
    env = os.environ.copy()
    # Exercise the reviewed current C contract, including accepted nullable EPSS
    # columns. The sealed historical C baseline remains available to compatibility
    # tests but is not the current delivery target.
    shared_dir = PROJECT_ROOT / "shared"
    verify_shared(shared_dir)
    env.update(
        A_E2E_DATABASE="intel_e2e_" + uuid.uuid4().hex,
        A_E2E_PASSWORD=secrets.token_hex(24),
        A_E2E_API_KEY=secrets.token_hex(32),
        A_E2E_C_SHARED=shared_dir.as_posix(),
        A_E2E_SUBNET=stack_subnet(project),
    )
    command = [
        "docker",
        "compose",
        "--env-file",
        ".env.example",
        "-f",
        "docker-compose.e2e.yml",
        "-p",
        project,
    ]

    def run(*args, timeout):
        result = subprocess.run(
            [*command, *args],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        output = result.stdout + result.stderr
        for secret in (env["A_E2E_PASSWORD"], env["A_E2E_API_KEY"]):
            output = output.replace(secret, "[REDACTED]")
        assert result.returncode == 0, f"{project}: exit={result.returncode}\n{output}"
        return output

    run("up", "-d", "--no-build", "--wait", "--wait-timeout", "45", timeout=60)
    # Take direct .Image evidence before successful teardown, not after it.
    expected_image = env.get("A_E2E_EXPECTED_IMAGE_ID")
    if expected_image is not None:
        for service in ("api", "worker"):
            container_id = run("ps", "-q", service, timeout=15).strip()
            assert container_id and "\n" not in container_id
            inspected = subprocess.run(
                ["docker", "inspect", container_id, "--format", "{{.Image}}"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            assert inspected.returncode == 0, f"image inspection failed: {service}"
            assert inspected.stdout.strip() == expected_image
            print(f"image_verified {service} {container_id} {expected_image}")
    failures_before = request.session.testsfailed
    yield run
    if request.session.testsfailed == failures_before:
        run("down", "--timeout", "10", timeout=40)
        print(f"{project}: containers removed; isolated evidence volumes retained")
    else:
        print(f"{project}: failed test stack retained; no automatic retry/cleanup")


def test_cve_fixture_pipeline_is_green_in_containers(isolated_stack) -> None:
    print(
        isolated_stack(
            "exec", "-T", "worker", "python", "scripts/smoke_delivery_pg.py", timeout=180
        )
    )


def test_cross_source_concurrency_has_no_deadlock_in_tested_cases(isolated_stack) -> None:
    print(
        isolated_stack(
            "exec", "-T", "worker", "python", "scripts/check_concurrency_pg.py", timeout=60
        )
    )


def test_document_pipeline_and_content_are_green_in_containers(isolated_stack) -> None:
    print(
        isolated_stack(
            "exec", "-T", "worker", "python", "-m", "scripts.smoke_documents_pg", timeout=60
        )
    )


def test_document_migration_fresh_and_every_step(isolated_stack) -> None:
    print(
        isolated_stack(
            "exec",
            "-T",
            "worker",
            "python",
            "-m",
            "scripts.check_document_migrations_pg",
            timeout=90,
        )
    )


def test_database_integrity_has_no_critical_inconsistency(isolated_stack) -> None:
    print(
        isolated_stack(
            "exec",
            "-T",
            "worker",
            "python",
            "scripts/audit_database.py",
            "--raw-root",
            "data/raw",
            timeout=60,
        )
    )


def test_actual_c_four_table_delivery_and_two_transaction_safety(isolated_stack) -> None:
    print(
        isolated_stack(
            "exec", "-T", "worker", "python", "-m", "scripts.check_c_delivery_pg", timeout=60
        )
    )


def test_controlled_runner_delivers_captured_regulation_to_isolated_c(isolated_stack) -> None:
    print(
        isolated_stack(
            "exec", "-T", "worker", "python", "-m", "scripts.check_c_delivery_runner", timeout=180
        )
    )
