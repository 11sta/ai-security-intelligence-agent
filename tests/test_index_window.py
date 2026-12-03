"""Window orchestration, isolation and failure-closed behavior without services."""

import ipaddress
import json
import subprocess
import urllib.error
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from scripts import check_index_window as controller
from validation import check_index_window as worker

IMAGE = "sha256:" + "a" * 64
PG = "sha256:" + "b" * 64
QDRANT = "sha256:" + "c" * 64


async def test_asset_seed_supplies_all_schema_required_columns(monkeypatch, tmp_path):
    """Check the actual setup inserts against ORM constraints without opening PG."""
    from sqlalchemy.sql.dml import Insert

    from shared.models import Asset, CveRecord, Source

    connection = SimpleNamespace(execute=AsyncMock(), run_sync=AsyncMock())

    @asynccontextmanager
    async def transaction():
        yield connection

    admin = SimpleNamespace(begin=transaction, dispose=AsyncMock())
    monkeypatch.setenv(
        "DATABASE_URL", "postgresql+asyncpg://ac_writer:" + "a" * 48 + "@postgres:5432/synthetic"
    )
    monkeypatch.setattr(worker, "create_async_engine", lambda *args, **kwargs: admin)
    monkeypatch.setattr(worker, "job", lambda version: "synthetic-job")
    monkeypatch.setattr(worker, "deliver", AsyncMock(return_value={"counts": {"inserted": 1}}))
    monkeypatch.setattr(worker, "snapshot", AsyncMock(return_value={"documents": [{"id": "synthetic-doc"}]}))
    monkeypatch.setattr(worker, "ROOT", tmp_path)
    await worker.setup()
    required = {
        model.__tablename__: {
            column.name
            for column in model.__table__.columns
            if not column.nullable and column.default is None and column.server_default is None
        }
        for model in (Source, CveRecord, Asset)
    }
    seen = set()
    for call in connection.execute.await_args_list:
        statement = call.args[0]
        if isinstance(statement, Insert) and statement.table.name in required:
            parameters = statement.compile().params
            assert all(parameters.get(column) is not None for column in required[statement.table.name])
            seen.add(statement.table.name)
    assert seen == set(required)
    admin.dispose.assert_awaited_once()


def test_offline_install_is_isolated_and_cannot_skip_the_same_version():
    template = (Path(__file__).resolve().parents[1] / "validation/Dockerfile.c-offline").read_text()
    assert template.index("WORKDIR /tmp") < template.index("pip uninstall")
    assert 'ENV PYTHONPATH=""' in template
    assert "python -I -m pip uninstall" in template
    assert "python -I -m pip install --no-index --no-deps --force-reinstall" in template


def test_compose_is_internal_unpublished_no_host_data_or_credentials():
    value = controller.compose_config(
        image=IMAGE, pg_image=PG, qdrant_image=QDRANT, token="1" * 12, password="2" * 48
    )
    assert value["networks"]["default"]["internal"] is True
    assert value["networks"]["default"]["ipam"]["config"] == [{"subnet": "10.213.17.0/24"}]
    for service in value["services"].values():
        assert "ports" not in service and "build" not in service
        assert service["pull_policy"] == "never"
        assert all(not mount.startswith(("/", ".", "F:")) for mount in service.get("volumes", []))
    env = value["services"]["api"]["environment"]
    assert env["LLM_PROVIDERS"] == "" and env["EMBEDDING_BACKEND"] == "none"
    assert all(value == "" for key, value in env.items() if key.endswith("API_KEY"))


def test_pinned_acceptance_subnet_is_unique_per_run_and_fails_closed():
    first = controller.acceptance_subnet("010203040506")
    assert first == "10.213.1.0/24"
    assert controller.acceptance_subnet("ffffffffffff") == "10.213.255.0/24"
    assert ipaddress.ip_network(first, strict=True).num_addresses == 256
    with pytest.raises(ValueError):
        controller.acceptance_subnet("not-a-token")


@pytest.mark.parametrize(
    "change",
    [{"image": "latest"}, {"pg_image": "postgres:16"}, {"token": "business"}, {"password": "unsafe'"}],
)
def test_compose_refuses_unpinned_or_unsafe_targets(change):
    kwargs = dict(image=IMAGE, pg_image=PG, qdrant_image=QDRANT, token="1" * 12, password="2" * 48)
    with pytest.raises(ValueError):
        controller.compose_config(**{**kwargs, **change})


@pytest.mark.parametrize("failure", [None, "verify", "index", "update", "timeout"])
def test_failure_keeps_queries_stopped_and_retains_redacted_evidence(tmp_path, monkeypatch, failure):
    monkeypatch.setattr(controller, "ROOT", tmp_path)
    monkeypatch.setenv("DEEPSEEK_API_KEY", "not-forwarded")
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        assert "DEEPSEEK_API_KEY" not in kwargs["env"]
        assert kwargs["timeout"] <= 55
        output, code = b"", 0
        if command[1:3] == ["image", "inspect"]:
            output = (
                PG
                if "postgres:16-alpine" in command
                else QDRANT
                if "qdrant/qdrant:v1.12.4" in command
                else IMAGE
            ).encode()
        elif command[1] == "inspect":
            output = b"false" if command[-1] == "{{.State.Running}}" else IMAGE.encode()
        elif command[-3:] == ["ps", "-q", "api"]:
            output = ("d" * 64).encode()
        if command[-1] == failure or (failure == "timeout" and command[-1] == "verify"):
            config = json.loads((kwargs["cwd"] / "compose.json").read_bytes())
            secret = config["services"]["postgres"]["environment"]["POSTGRES_PASSWORD"]
            if failure == "timeout":
                raise subprocess.TimeoutExpired(command, 55, output=secret.encode())
            output, code = secret.encode(), 1
        return subprocess.CompletedProcess(command, code, output, b"")

    monkeypatch.setattr(controller.subprocess, "run", run)
    if failure is None:
        report = controller.run_acceptance(image="local-current:acceptance", expected_image_id=IMAGE)
        assert report["state"] == "PASSED_VOLUMES_RETAINED"
        assert calls[-1][-3:] == ["down", "--timeout", "10"]
    else:
        with pytest.raises(RuntimeError):
            controller.run_acceptance(image="local-current:acceptance", expected_image_id=IMAGE)
        results = list((tmp_path / "data/test-tmp").glob("*/result.json"))
        report = json.loads(results[0].read_bytes())
        assert report["state"] == "FAILED_RETAINED"
        assert not any("down" in call for call in calls)
        assert sum("up" in call and call[-1] == "api" for call in calls) == 1
        secret = json.loads((results[0].parent / "compose.json").read_bytes())["services"]["postgres"][
            "environment"
        ]["POSTGRES_PASSWORD"]
        assert secret not in results[0].read_text()
        assert not any(secret in path.read_text() for path in results[0].parent.glob("*.stdout"))


def test_wrong_image_refuses_before_starting_any_service(tmp_path, monkeypatch):
    monkeypatch.setattr(controller, "ROOT", tmp_path)
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(command, 0, PG.encode(), b"")

    monkeypatch.setattr(controller.subprocess, "run", run)
    with pytest.raises(ValueError, match="identity"):
        controller.run_acceptance(image="current", expected_image_id=IMAGE)
    assert len(calls) == 1 and calls[0][1:3] == ["image", "inspect"]


@pytest.mark.asyncio
async def test_http_error_does_not_count_as_stopped_api(monkeypatch):
    def responding(*args):
        raise urllib.error.HTTPError("http://api:8000/healthz", 503, "Synthetic", {}, None)

    monkeypatch.setattr(worker, "request", responding)
    with pytest.raises(AssertionError, match="still responding"):
        await worker.quiet()


@pytest.mark.asyncio
async def test_stopped_http_with_live_index_connections_is_not_quiet(monkeypatch):
    from shared import db

    def stopped(*args):
        raise urllib.error.URLError("Synthetic connection refusal")

    monkeypatch.setattr(worker, "request", stopped)

    @asynccontextmanager
    async def scope():
        yield SimpleNamespace(execute=AsyncMock(return_value=SimpleNamespace(scalar_one=lambda: 1)))

    monkeypatch.setattr(db, "session_scope", scope)
    with pytest.raises(AssertionError, match="connections"):
        await worker.quiet()


def test_worker_rejects_non_isolated_environment_before_c_import(monkeypatch):
    monkeypatch.setenv("AC_MAINT_TEST_ONLY", "0")
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://user:secret@localhost:5432/business")
    with pytest.raises(PermissionError, match="isolated"):
        worker.configure("setup")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "fault",
    [
        None,
        "missing_disabled_reason",
        "qdrant_failure",
        "extra_degradation",
        "pg_fallback",
        "hybrid_mode",
        "no_candidates",
        "returned_count_mismatch",
        "rerank_enabled",
        "wrong_hit_mode",
        "wrong_hit_channel",
        "wrong_document",
        "old_text",
        "missing_new_text",
        "document_not_indexed",
        "old_document_body",
    ],
)
async def test_opened_requires_healthy_configured_sparse_search_and_current_content(monkeypatch, fault):
    identity = "synthetic-document"
    row = {"index_status": "indexed", "body_text": worker.NEW}
    hit = {
        "document_id": identity,
        "text": worker.NEW,
        "mode": "sparse",
        "matched_fields": ["sparse"],
    }
    stats = {
        "mode": "sparse",
        "degraded_reason": "embedding_disabled",
        "candidates": 1,
        "returned": 1,
        "rerank_enabled": False,
    }
    if fault == "missing_disabled_reason":
        stats["degraded_reason"] = None
    elif fault == "qdrant_failure":
        stats["degraded_reason"] = "qdrant_sparse_failed"
    elif fault == "extra_degradation":
        stats["degraded_reason"] = "embedding_disabled,rerank_failed"
    elif fault == "pg_fallback":
        stats["mode"] = "keyword_only"
    elif fault == "hybrid_mode":
        stats["mode"] = "hybrid"
    elif fault == "no_candidates":
        stats["candidates"] = 0
    elif fault == "returned_count_mismatch":
        stats["returned"] = 0
    elif fault == "rerank_enabled":
        stats["rerank_enabled"] = True
    elif fault == "wrong_hit_mode":
        hit["mode"] = "keyword_only"
    elif fault == "wrong_hit_channel":
        hit["matched_fields"] = ["pg_keyword"]
    elif fault == "wrong_document":
        hit["document_id"] = "another-document"
    elif fault == "old_text":
        hit["text"] = worker.NEW + worker.OLD
    elif fault == "missing_new_text":
        hit["text"] = "irrelevant"
    elif fault == "document_not_indexed":
        row["index_status"] = "failed"
    elif fault == "old_document_body":
        row["body_text"] = worker.NEW + worker.OLD
    saved = []

    def artifact(name, value=None):
        if value is not None:
            saved.append((name, value))
            return value
        return {"query_may_resume": True} if name == "verified" else {"document_id": identity}

    def request(path, payload=None):
        if path == "/api/documents/" + identity:
            return row
        assert path == "/api/search"
        assert payload == {"query": worker.NEW, "rerank": False, "top_k": 10}
        return {"stats": stats, "results": [hit]}

    monkeypatch.setattr(worker, "artifact", artifact)
    monkeypatch.setattr(worker, "request", request)
    if fault is None:
        await worker.opened()
        assert saved == [("completed", {"query_verified": True, "llm_verified": False, "synthetic": True})]
    else:
        with pytest.raises(AssertionError):
            await worker.opened()
        assert saved == []
