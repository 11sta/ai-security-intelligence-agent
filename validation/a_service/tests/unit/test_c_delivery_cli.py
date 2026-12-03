"""Default-deny and refusal behaviour of the A->C delivery runner (no database).

Every test here is pure: it exercises argument handling, offline dry-run and the
isolated-target guard. No PostgreSQL is started and no shared database is touched;
the isolated write path is covered by the container E2E
(``scripts.check_c_delivery_runner``).
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from pipeline.c_delivery_cli import main
from pipeline.contracts import DocumentFact, Evidence
from pipeline.delivery import DeliveryJob, save_job
from pipeline.ingest import DeliveryBatch, SourceFact
from pipeline.storage import EvidenceStore

_HEX32 = "0" * 32
_ISOLATED_URL = (
    "postgresql+asyncpg://a_delivery_" + _HEX32 + ":pw@postgres:5432/intel_cdelivery_" + _HEX32
)


def _saved_job(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[str, str]:
    monkeypatch.chdir(tmp_path)
    store = EvidenceStore(tmp_path)
    evidence = Evidence(
        source_id="unit_source",
        raw_sha256="a" * 64,
        captured_at=datetime(2026, 1, 1, tzinfo=UTC),
        parser_version="unit-v1",
        locator="https://example.invalid/doc",
    )
    document = DocumentFact(
        external_id="doc-1",
        doc_type="blog",
        title="Unit document",
        body_text="unit body",
        body_kind="excerpt",
        url="https://example.invalid/doc",
        evidence=evidence,
    )
    source = SourceFact(
        id="unit_source",
        name="Unit source",
        kind="rss",
        category="blog",
        base_url="https://example.invalid",
    )
    job = DeliveryJob(
        batch=DeliveryBatch(source=source, documents=(document,)), document_versions=()
    )
    return save_job(store, job)


def _payload(capsys: pytest.CaptureFixture[str]) -> dict:
    return json.loads(capsys.readouterr().out.strip().splitlines()[-1])


def test_no_arguments_refuses(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 1
    payload = _payload(capsys)
    assert payload["status"] == "refused" and payload["database_written"] is False


def test_check_is_side_effect_free(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--check"]) == 0
    payload = _payload(capsys)
    assert payload["database_written"] is False
    assert "pipeline.ingest.write_batch" in payload["reused"]
    assert payload["production_write_path"] is False


def test_dry_run_reports_counts_offline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("DATABASE_URL", raising=False)
    relative, digest = _saved_job(tmp_path, monkeypatch)
    assert main(["--dry-run", "--job", relative, "--job-sha256", digest]) == 0
    payload = _payload(capsys)
    assert payload["documents"] == 1 and payload["database_contacted"] is False
    assert payload["external_ids"] == ["doc-1"]


def test_job_digest_mismatch_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    relative, _digest = _saved_job(tmp_path, monkeypatch)
    assert main(["--dry-run", "--job", relative, "--job-sha256", "0" * 64]) == 1
    assert _payload(capsys)["error_type"] == "ValueError"


def test_execute_requires_isolated_opt_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    relative, digest = _saved_job(tmp_path, monkeypatch)
    code = main(
        [
            "--execute",
            "--job",
            relative,
            "--job-sha256",
            digest,
            "--attempt",
            "a",
            "--actor",
            "t",
        ]
    )
    assert code == 1
    assert _payload(capsys)["status"] == "refused"


@pytest.mark.parametrize(
    "url",
    [
        "postgresql+asyncpg://other:pw@postgres:5432/realdb",
        _ISOLATED_URL.replace("@postgres:", "@db.internal:"),
    ],
)
def test_execute_rejects_non_isolated_target(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    url: str,
) -> None:
    monkeypatch.setenv("A_C_DELIVERY_ISOLATED_TEST", "1")
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("DATABASE_URL", url)
    relative, digest = _saved_job(tmp_path, monkeypatch)
    code = main(
        [
            "--execute",
            "--isolated-test",
            "--job",
            relative,
            "--job-sha256",
            digest,
            "--attempt",
            "a",
            "--actor",
            "t",
        ]
    )
    assert code == 1
    assert _payload(capsys)["status"] == "refused"


def test_execute_requires_environment_marker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("DATABASE_URL", _ISOLATED_URL)
    monkeypatch.delenv("A_C_DELIVERY_ISOLATED_TEST", raising=False)
    relative, digest = _saved_job(tmp_path, monkeypatch)
    code = main(
        [
            "--execute",
            "--isolated-test",
            "--job",
            relative,
            "--job-sha256",
            digest,
            "--attempt",
            "a",
            "--actor",
            "t",
        ]
    )
    assert code == 1
    assert _payload(capsys)["status"] == "refused"


def test_execute_requires_safe_attempt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("A_C_DELIVERY_ISOLATED_TEST", "1")
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("DATABASE_URL", _ISOLATED_URL)
    relative, digest = _saved_job(tmp_path, monkeypatch)
    code = main(
        [
            "--execute",
            "--isolated-test",
            "--job",
            relative,
            "--job-sha256",
            digest,
            "--attempt",
            "../escape",
            "--actor",
            "t",
        ]
    )
    assert code == 1
    assert _payload(capsys)["status"] == "refused"


def test_preflight_rejects_non_isolated_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://u:p@db.internal:5432/realdb")
    relative, digest = _saved_job(tmp_path, monkeypatch)
    assert main(["--preflight", "--job", relative, "--job-sha256", digest]) == 1
    assert _payload(capsys)["status"] == "refused"


def test_two_modes_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    relative, digest = _saved_job(tmp_path, monkeypatch)
    code = main(["--dry-run", "--preflight", "--job", relative, "--job-sha256", digest])
    assert code == 1
    assert _payload(capsys)["status"] == "refused"
