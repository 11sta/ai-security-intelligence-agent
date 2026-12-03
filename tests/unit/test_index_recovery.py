"""Synthetic explicit recovery only; no indexer, network, C imports or labels."""

import json
from contextlib import asynccontextmanager
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy.engine import make_url

from pipeline.index_recovery import IndexRecoveryPermit, apply_index_recovery, prepare_index_recovery
from pipeline.ingest import database_fingerprint
from pipeline.storage import EvidenceStore
from tests.unit.test_provenance_correction import Session, checked_input

URL = "postgresql+asyncpg://synthetic:unused@127.0.0.1:1/isolated"


class RecoverySession(Session):
    def __init__(self, row):
        super().__init__(row)
        self.row["index_status"] = "failed"
        self.row["index_error"] = "Synthetic retained failure"
        self.new, self.dirty, self.deleted = (), (), ()
        self.elevated, self.busy = False, False

    def get_bind(self):
        return SimpleNamespace(echo=False, url=make_url(URL))

    @asynccontextmanager
    async def begin_nested(self):
        snapshot = deepcopy((self.row, self.source))
        try:
            yield
        except BaseException:
            self.row, self.source = snapshot
            raise

    async def execute(self, statement, parameters=None):
        sql = str(statement)
        if "FROM pg_roles" in sql:
            value = self.elevated
        elif "pg_try_advisory" in sql:
            value = not self.busy
        elif sql.startswith("UPDATE public.documents"):
            self.row["index_status"] = "pending"
            value = None
        elif sql.startswith("UPDATE public.sources"):
            self.source["cursor"] = json.loads(parameters["cursor"])
            value = None
        else:
            return await super().execute(statement, parameters)
        self.sql.append(sql)
        return SimpleNamespace(scalar_one=lambda: value)


async def prepared(tmp_path):
    store = EvidenceStore(tmp_path)
    row = checked_input(store)[4]
    session = RecoverySession(row)
    plan, path, digest = await prepare_index_recovery(
        session,
        store=store,
        source_id=row["source_id"],
        external_ids=(row["external_id"],),
        database_fingerprint=database_fingerprint(URL),
    )
    permit = IndexRecoveryPermit(
        approved=True,
        plan_sha256=digest,
        database_fingerprint=database_fingerprint(URL),
        checked_at=datetime.now(UTC),
        operator="Synthetic operator",
        all_indexers_stopped=True,
        indexing_entrypoints_blocked=True,
        all_writers_stopped=True,
    )
    return store, session, plan, path, permit


@pytest.mark.asyncio
async def test_read_only_prepare_and_only_status_changed_audited_replay(tmp_path):
    store, session, plan, path, permit = await prepared(tmp_path)
    assert (
        json.loads(store.read_review(path, permit.plan_sha256))["documents"][0]["previous_error"]
        == session.row["index_error"]
    )
    assert not any("UPDATE" in sql for sql in session.sql)
    before = deepcopy(session.row)
    result = await apply_index_recovery(session, plan=plan, permit=permit)
    assert result["requeued"] == 1 and result["indexing_verified"] is False
    assert session.row == {**before, "index_status": "pending"}
    accepted = deepcopy((session.row, session.source))
    assert (await apply_index_recovery(session, plan=plan, permit=permit))["unchanged"] == 1
    assert (session.row, session.source) == accepted


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "fault",
    [
        "approved",
        "all_indexers_stopped",
        "indexing_entrypoints_blocked",
        "all_writers_stopped",
        "expired",
        "future",
        "hash",
        "target",
        "source",
        "document",
        "busy",
        "elevated",
        "dirty",
        "rls",
    ],
)
async def test_invalid_or_stale_maintenance_leaves_all_state_unchanged(tmp_path, fault):
    _, session, plan, _, permit = await prepared(tmp_path)
    if fault in {"approved", "all_indexers_stopped", "indexing_entrypoints_blocked", "all_writers_stopped"}:
        permit = permit.model_copy(update={fault: False})
    elif fault == "expired":
        permit = permit.model_copy(update={"checked_at": datetime.now(UTC) - timedelta(seconds=301)})
    elif fault == "future":
        permit = permit.model_copy(update={"checked_at": datetime.now(UTC) + timedelta(seconds=5)})
    elif fault == "hash":
        permit = permit.model_copy(update={"plan_sha256": "b" * 64})
    elif fault == "target":
        permit = permit.model_copy(update={"database_fingerprint": "b" * 64})
    elif fault == "source":
        session.source["doc_count"] = 2
    elif fault == "document":
        session.row["revision"] = 8
    elif fault == "busy":
        session.busy = True
    elif fault == "elevated":
        session.elevated = True
    elif fault == "dirty":
        session.dirty = (object(),)
    else:
        session.rls = True
    before = deepcopy((session.row, session.source))
    with pytest.raises((PermissionError, ValueError, RuntimeError)):
        await apply_index_recovery(session, plan=plan, permit=permit)
    assert (session.row, session.source) == before


@pytest.mark.asyncio
@pytest.mark.parametrize("state", ["pending", "indexed", "skipped", None])
async def test_non_failed_records_cannot_be_prepared(tmp_path, state):
    store, session, plan, _, _ = await prepared(tmp_path)
    session.row["index_status"] = state
    with pytest.raises(ValueError, match="only explicitly failed"):
        await prepare_index_recovery(
            session,
            store=store,
            source_id=plan.source_id,
            external_ids=(session.row["external_id"],),
            database_fingerprint=plan.database_fingerprint,
        )
