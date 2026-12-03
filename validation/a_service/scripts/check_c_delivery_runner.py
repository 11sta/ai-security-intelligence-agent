"""Controlled A->C runner acceptance on a one-shot, auto-cleaned isolated C PG.

The delivery job is built from the previously captured real ``cac_genai_2023``
processed record (never a synthetic substitute). This driver provisions a
generated-name database and four-table-only role, drives ``pipeline.c_delivery_cli``
through its modes as a subprocess, and asserts the default-deny, idempotency,
rollback and audit behaviour. The database and role are dropped on every exit.

Only the E2E worker's ``postgres`` / ``e2e`` / ``intel_e2e_<UUID>`` configuration is
accepted. No shared database, no production credentials, no C ORM/schema change, no
D-1 transport or D-2 pagination change.
"""

from __future__ import annotations

import importlib
import json
import os
import re
import secrets
import subprocess
import sys
import traceback
import uuid
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError

from pipeline.contract_verification import EPSS_C_COMMIT as C_COMMIT
from pipeline.contract_verification import verify_shared
from pipeline.contracts import DocumentFact
from pipeline.delivery import DeliveryJob, save_job
from pipeline.ingest import DeliveryBatch, SourceFact
from pipeline.sources.registry import SOURCES
from pipeline.storage import EvidenceStore

REPO_ROOT = Path(__file__).resolve().parents[1]
SHARED_DIR = Path(os.environ.get("A_C_DELIVERY_C_SHARED", "/opt/c-contract/shared"))
ARTIFACT_DIR = Path(os.environ.get("A_C_DELIVERY_REAL_ARTIFACT_DIR", "/opt/real-evidence"))
_E2E_DB = re.compile(r"intel_e2e_[0-9a-f]{32}\Z")


def _load_real_document() -> DocumentFact:
    candidates = sorted(ARTIFACT_DIR.glob("*.processed.json"))
    if len(candidates) != 1:
        raise ValueError("exactly one captured processed artifact is required")
    receipt = json.loads(candidates[0].read_bytes())
    if receipt.get("source_id") != "cac_genai_2023" or len(receipt.get("documents", [])) != 1:
        raise ValueError("unexpected captured artifact shape")
    document = DocumentFact.model_validate(receipt["documents"][0])
    if document.synthetic or document.doc_type != "regulation":
        raise ValueError("captured artifact is not the real regulation record")
    return document


def _call_cli(
    args: list[str], env: dict[str, str], secrets_to_hide: tuple[str, ...]
) -> tuple[int, dict[str, Any], str]:
    proc = subprocess.run(
        [sys.executable, "-m", "pipeline.c_delivery_cli", *args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=90,
        check=False,
    )
    output = (proc.stdout or "") + (proc.stderr or "")
    for secret in secrets_to_hide:
        output = output.replace(secret, "[REDACTED]")
    payload: dict[str, Any] = {}
    for line in reversed((proc.stdout or "").splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                payload = {}
            break
    return proc.returncode, payload, output


def failure_locations(exc: BaseException) -> list[dict[str, str | int]]:
    """Expose safe project-relative frames without exception text or locals."""
    root = Path(__file__).resolve().parents[1]
    pipeline_root = Path(__file__).resolve().parents[2] / "pipeline"
    locations: list[dict[str, str | int]] = []
    for frame, line in traceback.walk_tb(exc.__traceback__):
        filename = Path(frame.f_code.co_filename).resolve()
        try:
            relative = filename.relative_to(root)
        except ValueError:
            try:
                relative = Path("pipeline") / filename.relative_to(pipeline_root)
            except ValueError:
                continue
        if relative.parts[0] not in {"scripts", "pipeline"}:
            continue
        locations.append({"file": relative.as_posix(), "line": line})
    return locations[-12:]


def main() -> int:
    bootstrap = os.environ.get("DATABASE_URL", "")
    parsed = make_url(bootstrap)
    if (
        os.environ.get("ENVIRONMENT") != "test"
        or parsed.drivername != "postgresql+psycopg"
        or parsed.host != "postgres"
        or parsed.username != "e2e"
        or _E2E_DB.fullmatch(parsed.database or "") is None
    ):
        raise PermissionError("isolated E2E worker database required before any setup")
    verify_shared(SHARED_DIR)
    if any(key == "shared" or key.startswith("shared.") for key in sys.modules):
        raise RuntimeError("C runtime already imported before pinned source validation")
    sys.path.insert(0, str(SHARED_DIR.parent))
    models = importlib.import_module("shared.models")
    database = importlib.import_module("shared.db")
    assert Path(models.__file__).resolve() == SHARED_DIR / "models.py"

    store = EvidenceStore(REPO_ROOT)
    workspace = REPO_ROOT
    os.chdir(workspace)
    document = _load_real_document()
    definition = SOURCES["cac_genai_2023"]
    source = SourceFact(
        id="cac_genai_2023",
        name="CAC generative-AI interim measures (captured)",
        kind="html",
        category="regulation",
        base_url=definition.endpoint.url,
    )
    batch = DeliveryBatch(source=source, documents=(document,))
    relative, digest = save_job(store, DeliveryJob(batch=batch, document_versions=()))

    identifier = uuid.uuid4().hex
    name, role, password = (
        "intel_cdelivery_" + identifier,
        "a_delivery_" + identifier,
        secrets.token_hex(24),
    )
    setup = create_engine(
        bootstrap, isolation_level="AUTOCOMMIT", connect_args={"connect_timeout": 5}
    )
    admin = None
    target = ""
    results: list[str] = []
    keep = os.environ.get("A_C_DELIVERY_KEEP") == "1"
    try:
        with setup.connect() as connection:
            connection.execute(text(f'CREATE DATABASE "{name}"'))
            connection.execute(text(f"CREATE ROLE \"{role}\" LOGIN PASSWORD '{password}'"))
        admin = create_engine(
            parsed.set(database=name),
            connect_args={"connect_timeout": 5, "options": "-c statement_timeout=5000"},
        )
        database.Base.metadata.create_all(admin)
        with admin.begin() as connection:
            connection.execute(text("REVOKE CREATE ON SCHEMA public FROM PUBLIC"))
            connection.execute(text(f'GRANT CONNECT ON DATABASE "{name}" TO "{role}"'))
            connection.execute(text(f'GRANT USAGE ON SCHEMA public TO "{role}"'))
            connection.execute(
                text(
                    "GRANT SELECT,INSERT,UPDATE,DELETE ON "
                    f'sources,documents,cves,cve_documents TO "{role}"'
                )
            )
        target = parsed.set(
            drivername="postgresql+asyncpg", database=name, username=role, password=password
        ).render_as_string(hide_password=False)

        def counts() -> dict[str, int]:
            with admin.connect() as connection:  # type: ignore[union-attr]
                return {
                    "sources": connection.scalar(text("SELECT count(*) FROM sources")),
                    "documents": connection.scalar(text("SELECT count(*) FROM documents")),
                    "cves": connection.scalar(text("SELECT count(*) FROM cves")),
                    "cve_documents": connection.scalar(text("SELECT count(*) FROM cve_documents")),
                }

        base_env = os.environ.copy()
        base_env.update(
            DATABASE_URL=target,
            SQL_ECHO="false",
            ENVIRONMENT="test",
            A_C_DELIVERY_ISOLATED_TEST="1",
            A_C_DELIVERY_C_SHARED=str(SHARED_DIR),
        )
        hide = (password,)

        # 1. no arguments -> refuse, no write
        rc, payload, _ = _call_cli([], base_env, hide)
        assert rc == 1 and payload.get("status") == "refused", payload
        results.append("no-argument default refusal")

        # 2. --check -> side-effect free
        rc, payload, _ = _call_cli(["--check"], base_env, hide)
        assert rc == 0 and payload.get("database_written") is False, payload
        results.append("check mode is side-effect free")

        # 3. --execute without the explicit opt-in flag -> refuse
        rc, payload, _ = _call_cli(
            ["--execute", "--job", relative, "--job-sha256", digest, "--attempt", "x"],
            base_env,
            hide,
        )
        assert rc == 1 and payload.get("status") == "refused", payload

        # 4. --execute with opt-in but no environment marker -> refuse
        env_no_marker = dict(base_env)
        env_no_marker.pop("A_C_DELIVERY_ISOLATED_TEST", None)
        rc, payload, _ = _call_cli(
            [
                "--execute",
                "--isolated-test",
                "--recover-uncertain",
                "--job",
                relative,
                "--job-sha256",
                digest,
                "--attempt",
                "nomarker",
                "--actor",
                "e2e",
            ],
            env_no_marker,
            hide,
        )
        assert rc == 1 and payload.get("status") == "refused", payload

        # 5. --execute against a non-isolated target -> refuse before any connection
        env_foreign = dict(base_env)
        env_foreign["DATABASE_URL"] = "postgresql+asyncpg://evil:secret@db.example.com/prod"
        rc, payload, _ = _call_cli(
            [
                "--execute",
                "--isolated-test",
                "--recover-uncertain",
                "--job",
                relative,
                "--job-sha256",
                digest,
                "--attempt",
                "foreign",
                "--actor",
                "e2e",
            ],
            env_foreign,
            hide,
        )
        assert rc == 1 and payload.get("status") == "refused", payload
        results.append("unauthorized/unknown-target execution refusal")

        before = counts()
        # 6. --dry-run is fully offline and writes nothing
        rc, payload, _ = _call_cli(
            ["--dry-run", "--job", relative, "--job-sha256", digest], base_env, hide
        )
        assert rc == 0 and payload.get("database_written") is False, payload
        assert payload.get("documents") == 1 and payload.get("database_contacted") is False
        assert counts() == before
        results.append("offline dry-run writes nothing")

        # 7. --preflight reads the isolated target without writing
        rc, payload, _ = _call_cli(
            ["--preflight", "--job", relative, "--job-sha256", digest], base_env, hide
        )
        assert rc == 0 and payload.get("snapshot_only") is True, payload
        assert payload.get("source_present") is False and payload.get("database_written") is False
        assert counts() == before
        results.append("read-only preflight snapshot")

        # Old captured Jobs deliberately test explicit legacy compatibility. The
        # checked path is tested separately; default execution must refuse this.
        rc, payload, _ = _call_cli(
            [
                "--execute",
                "--isolated-test",
                "--job",
                relative,
                "--job-sha256",
                digest,
                "--attempt",
                "quality-required",
                "--actor",
                "e2e-runner",
            ],
            base_env,
            hide,
        )
        assert rc == 1 and payload.get("status") == "refused", payload
        assert counts() == before
        results.append("unbound historical Job refused by default before writes")

        # 8. first real insert of the captured cac regulation document (legacy)
        rc, payload, _ = _call_cli(
            [
                "--execute",
                "--isolated-test",
                "--job",
                relative,
                "--job-sha256",
                digest,
                "--attempt",
                "first",
                "--legacy-job",
                "--actor",
                "e2e-runner",
            ],
            base_env,
            hide,
        )
        assert rc == 0 and payload.get("state") == "C_TRANSACTION_COMMITTED", payload
        assert payload["counts"]["inserted"] == 1, payload
        snapshot = payload["acceptance"]
        assert snapshot["source_present"] is True and snapshot["source_category"] == "regulation"
        assert snapshot["source_enabled"] is False and snapshot["source_doc_count"] == 1
        assert snapshot["documents"][0]["index_status"] == "pending"
        assert snapshot["documents"][0]["doc_type"] == "regulation"
        assert snapshot["cve_document_links"] == 0
        after_first = counts()
        assert after_first["documents"] == before["documents"] + 1
        assert after_first["sources"] == before["sources"] + 1
        assert after_first["cves"] == before["cves"]
        audit = json.loads(
            (store.review_root / f"deliveries/{digest}.first.cli-audit.json").read_bytes()
        )
        assert audit["counts"]["inserted"] == 1 and audit["actor"] == "e2e-runner"
        assert "secret" not in json.dumps(audit) and password not in json.dumps(audit)
        results.append(
            "real cac regulation inserted; acceptance category=regulation enabled=False "
            "documents=1 index_status=pending cve_document_links=0 + audit"
        )

        # 9. a second attempt without explicit recovery -> refuse, no change
        rc, payload, _ = _call_cli(
            [
                "--execute",
                "--isolated-test",
                "--job",
                relative,
                "--job-sha256",
                digest,
                "--attempt",
                "second",
                "--legacy-job",
                "--actor",
                "e2e-runner",
            ],
            base_env,
            hide,
        )
        assert rc == 1 and payload.get("status") == "refused", payload
        assert counts() == after_first

        # 10. explicit idempotent replay -> unchanged, no duplicate
        rc, payload, _ = _call_cli(
            [
                "--execute",
                "--isolated-test",
                "--recover-uncertain",
                "--job",
                relative,
                "--job-sha256",
                digest,
                "--attempt",
                "replay",
                "--legacy-job",
                "--actor",
                "e2e-runner",
            ],
            base_env,
            hide,
        )
        assert rc == 0 and payload["counts"]["unchanged"] == 1, payload
        assert counts() == after_first
        results.append("prior-attempt refusal and explicit idempotent replay")

        # 11. preflight now reports the delivered row, still read-only
        rc, payload, _ = _call_cli(
            ["--preflight", "--job", relative, "--job-sha256", digest], base_env, hide
        )
        assert rc == 0 and payload["source_present"] is True, payload
        assert (
            payload["source_doc_count"] == 1
            and payload["existing_documents"][0]["index_status"] == "pending"
        )
        assert counts() == after_first
        results.append("post-delivery preflight reflects pending index status")

        # 12. an update to an unversioned body is refused, transaction rolls back
        changed = batch.model_copy(
            update={
                "documents": (
                    document.model_copy(
                        update={
                            "body_text": document.body_text + "\n\n(modified behavioural probe)",
                            "modified_at": document.evidence.captured_at,
                        }
                    ),
                )
            }
        )
        update_rel, update_digest = save_job(
            store, DeliveryJob(batch=changed, document_versions=())
        )
        rc, payload, _ = _call_cli(
            [
                "--execute",
                "--isolated-test",
                "--job",
                update_rel,
                "--job-sha256",
                update_digest,
                "--attempt",
                "update",
                "--legacy-job",
                "--actor",
                "e2e-runner",
            ],
            base_env,
            hide,
        )
        assert rc == 1 and payload.get("status") == "paused", payload
        assert counts() == after_first
        results.append("changed-body update refused and rolled back")

        # 13. a global body-hash collision rolls back the newly inserted source
        dupe_source = source.model_copy(
            update={"id": "cac_dupe_" + identifier[:8], "name": "CAC duplicate"}
        )
        dupe = DeliveryBatch(
            source=dupe_source,
            documents=(
                document.model_copy(
                    update={
                        "evidence": document.evidence.model_copy(
                            update={"source_id": dupe_source.id}
                        )
                    }
                ),
            ),
        )
        dupe_rel, dupe_digest = save_job(store, DeliveryJob(batch=dupe, document_versions=()))
        rc, payload, _ = _call_cli(
            [
                "--execute",
                "--isolated-test",
                "--job",
                dupe_rel,
                "--job-sha256",
                dupe_digest,
                "--attempt",
                "collision",
                "--legacy-job",
                "--actor",
                "e2e-runner",
            ],
            base_env,
            hide,
        )
        assert rc == 1 and payload.get("status") == "paused", payload
        assert counts() == after_first
        results.append("global content-hash collision rolls back whole transaction")

        # 14. an occupied writer gate fails fast with no partial write
        with admin.begin() as holder:  # type: ignore[union-attr]
            holder.execute(text("SELECT pg_advisory_xact_lock(1095780695,1)"))
            rc, payload, _ = _call_cli(
                [
                    "--execute",
                    "--isolated-test",
                    "--recover-uncertain",
                    "--job",
                    relative,
                    "--job-sha256",
                    digest,
                    "--attempt",
                    "busy",
                    "--legacy-job",
                    "--actor",
                    "e2e-runner",
                ],
                base_env,
                hide,
            )
        assert rc == 1 and payload.get("status") == "paused", payload
        assert counts() == after_first
        results.append("advisory-gate contention fails fast, no partial writes")

        print(
            json.dumps(
                {"status": "PASS", "C_commit": C_COMMIT, "database": name, "checks": results}
            )
        )
        return 0
    except (
        SQLAlchemyError,
        ValueError,
        TypeError,
        KeyError,
        OSError,
        ImportError,
        TimeoutError,
        AssertionError,
        RuntimeError,
        subprocess.TimeoutExpired,
    ) as exc:
        print(
            json.dumps(
                {
                    "status": "PAUSED",
                    "database": name,
                    "error_type": type(exc).__name__,
                    "locations": failure_locations(exc),
                }
            )
        )
        return 1
    finally:
        if admin is not None:
            admin.dispose()
        if not keep and target:
            try:
                with setup.connect() as connection:
                    connection.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
                    connection.execute(text(f'DROP ROLE IF EXISTS "{role}"'))
            except SQLAlchemyError:
                pass
        setup.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
