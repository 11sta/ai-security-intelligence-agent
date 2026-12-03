"""Synthetic provenance-only plans, with no C imports, database or human labels."""

import json
from copy import deepcopy
from types import SimpleNamespace

import pytest

import pipeline.delivery as delivery
import pipeline.provenance_correction as correction
from pipeline.delivery import DeliveryJob, save_checked_job, save_job
from pipeline.handover import fingerprint
from pipeline.ingest import WritePermit, batch_digest, prepare_delivery, write_batch
from pipeline.storage import EvidenceStore
from tests.unit.test_pipeline_quality import IDENTITY, STAMP, advisory, cna_batch


def checked_input(store):
    doc = advisory(store)
    trace = {
        "source_id": doc.evidence.source_id,
        "raw_sha256": doc.evidence.raw_sha256,
        "source_url": doc.evidence.locator,
        "captured_at": STAMP.isoformat(),
    }
    provenance = {
        "schema_version": "object-scoped-v2",
        "document_fields": {
            "title": {**trace, "json_pointer": "/0/summary"},
            "body_text": {**trace, "json_pointer": "/0/description"},
        },
        "dossier_fields": {"title": {"object_scope": "cves", "cve_id": IDENTITY, "authority": "CNA"}},
    }
    doc = doc.model_copy(update={"metadata": {**doc.metadata, "field_provenance": provenance}})
    batch = cna_batch(store).model_copy(update={"documents": (doc,)})
    job = DeliveryJob(batch=batch, document_versions=())
    relative, digest = save_checked_job(store, job)
    projection = prepare_delivery(batch)["documents"][0]
    row = json.loads(json.dumps(projection, default=lambda value: value.isoformat()))
    row.update(revision=7, index_status="indexed", chunk_count=11, index_error=None, indexed_at=None)
    row["meta"]["field_provenance"] = {"title": "CNA"}
    return job, relative, digest, projection, row


class Session:
    def __init__(self, row):
        self.row = deepcopy(row)
        self.source = {"id": row["source_id"], "cursor": {"original": {"kept": None}}, "doc_count": 1}
        self.orm = SimpleNamespace(id=row["source_id"], cursor=deepcopy(self.source["cursor"]))
        self.sql = []
        self.rls = False

    async def execute(self, statement, parameters=None):
        sql = str(statement)
        self.sql.append(sql)
        if "bool_or" in sql:
            value = self.rls
        elif "to_jsonb(s)" in sql:
            value = deepcopy(self.source)
        elif "to_jsonb(d)" in sql:
            value = deepcopy(self.row)
        elif sql.startswith("UPDATE"):
            self.row["meta"] = json.loads(parameters["meta"])
            value = None
        else:
            value = None
        return SimpleNamespace(scalar_one=lambda: value, scalar_one_or_none=lambda: value)

    async def flush(self):
        self.source["cursor"] = deepcopy(self.orm.cursor)


async def prepared(tmp_path):
    store = EvidenceStore(tmp_path)
    job, relative, digest, projection, row = checked_input(store)
    session = Session(row)
    plan, path, approved = await correction.prepare_provenance_correction(
        session, store=store, relative=relative, job_sha256=digest, database_fingerprint="a" * 64
    )
    return store, job, session, plan, path, approved, projection


def test_only_subtree_changes_and_inputs_remain_immutable(tmp_path):
    _, _, _, projection, row = checked_input(EvidenceStore(tmp_path))
    original = deepcopy(row)
    after = correction.corrected_row(row, projection)
    assert row == original
    assert after["meta"]["field_provenance"] == projection["meta"]["field_provenance"]
    after["meta"]["field_provenance"] = original["meta"]["field_provenance"]
    assert after == original


@pytest.mark.parametrize(
    "field",
    [
        "title",
        "summary",
        "body_text",
        "content_hash",
        "source_id",
        "cve_ids",
        "published_at",
        "ai_security_category",
    ],
)
def test_reject_other_document_fields(tmp_path, field):
    _, _, _, projection, row = checked_input(EvidenceStore(tmp_path))
    row[field] = "different"
    with pytest.raises(PermissionError, match="document fields"):
        correction.corrected_row(row, projection)


@pytest.mark.parametrize("old", [None, {}, {"title": "CNA"}])
def test_missing_and_null_provenance_are_preserved_in_snapshot(tmp_path, old):
    _, _, _, projection, row = checked_input(EvidenceStore(tmp_path))
    row["meta"]["field_provenance"] = old
    assert correction.corrected_row(row, projection)["meta"]["field_provenance"] is not None
    del row["meta"]["field_provenance"]
    assert correction.corrected_row(row, projection)["meta"]["field_provenance"] is not None


def test_other_metadata_and_identical_correction_refused(tmp_path):
    _, _, _, projection, row = checked_input(EvidenceStore(tmp_path))
    row["meta"]["unrelated"] = None
    with pytest.raises(PermissionError, match="only meta"):
        correction.corrected_row(row, projection)
    del row["meta"]["unrelated"]
    row["meta"] = deepcopy(projection["meta"])
    with pytest.raises(ValueError, match="already identical"):
        correction.corrected_row(row, projection)


@pytest.mark.asyncio
async def test_prepare_is_read_only_hash_addressable_and_does_not_approve(tmp_path):
    store, job, session, plan, path, digest, _ = await prepared(tmp_path)
    assert correction.ProvenanceCorrectionPlan.model_validate_json(store.read_review(path, digest)) == plan
    assert plan.batch_sha256 == batch_digest(job.batch)
    assert plan.changes[0].old_present and plan.changes[0].old_provenance == {"title": "CNA"}
    assert not any("UPDATE" in sql or "FOR UPDATE" in sql for sql in session.sql)
    permit = WritePermit(approved_batch_sha256=plan.batch_sha256, database_fingerprint="a" * 64)
    assert not permit.approved
    assert permit.model_dump() == {
        "approved": False,
        "approved_batch_sha256": plan.batch_sha256,
        "database_fingerprint": "a" * 64,
        "indexer_quiescent": False,
        "cve_reparse_states": {},
    }


@pytest.mark.asyncio
async def test_apply_and_replay_exact_whole_state(tmp_path):
    _, _, session, plan, _, digest, projection = await prepared(tmp_path)
    original = deepcopy(session.row)

    async def apply():
        return await correction.apply_provenance_correction(
            session,
            source=session.orm,
            plan=plan,
            expected_sha256=digest,
            database_fingerprint="a" * 64,
            batch_sha256=plan.batch_sha256,
            projections=[projection],
        )

    assert await apply() == {"updated": 1, "unchanged": 0}
    accepted = deepcopy((session.source, session.row))
    assert fingerprint(session.row) == plan.changes[0].after_sha256
    changed = deepcopy(session.row)
    changed["meta"]["field_provenance"] = original["meta"]["field_provenance"]
    assert changed == original
    assert await apply() == {"updated": 0, "unchanged": 1}
    assert (session.source, session.row) == accepted
    assert any("FOR UPDATE" in sql for sql in session.sql)


@pytest.mark.asyncio
@pytest.mark.parametrize("fault", ["hash", "target", "batch", "source", "document", "scope", "rls"])
async def test_fail_closed_snapshots_and_approval(tmp_path, fault):
    _, _, session, plan, _, digest, projection = await prepared(tmp_path)
    kwargs = dict(
        source=session.orm,
        plan=plan,
        expected_sha256=digest,
        database_fingerprint="a" * 64,
        batch_sha256=plan.batch_sha256,
        projections=[projection],
    )
    if fault == "hash":
        kwargs["expected_sha256"] = "b" * 64
    elif fault == "target":
        kwargs["database_fingerprint"] = "b" * 64
    elif fault == "batch":
        kwargs["batch_sha256"] = "b" * 64
    elif fault == "source":
        session.source["doc_count"] = 2
    elif fault == "document":
        session.row["index_error"] = "C changed"
    elif fault == "scope":
        kwargs["projections"] = []
    else:
        session.rls = True
    before = deepcopy((session.source, session.row))
    with pytest.raises((ValueError, PermissionError)):
        await correction.apply_provenance_correction(session, **kwargs)
    assert (session.source, session.row) == before


@pytest.mark.asyncio
async def test_writer_refuses_unpaired_plan_before_target_import(tmp_path):
    _, job, _, plan, _, _, _ = await prepared(tmp_path)
    permit = WritePermit(
        approved=True,
        approved_batch_sha256=batch_digest(job.batch),
        database_fingerprint="a" * 64,
        provenance_plan=plan,
    )
    with pytest.raises(ValueError, match="both|explicit plan"):
        await write_batch(job.batch, permit=permit)


@pytest.mark.asyncio
async def test_delivery_requires_exact_checked_job_before_writer(tmp_path, monkeypatch):
    store, job, _, plan, _, digest, _ = await prepared(tmp_path)
    relative, unbound = save_job(store, job)
    plan = plan.model_copy(update={"job_sha256": unbound})
    permit = WritePermit(
        approved=True,
        approved_batch_sha256=batch_digest(job.batch),
        database_fingerprint="a" * 64,
        provenance_plan=plan,
        provenance_sha256=correction.plan_digest(plan),
    )

    async def forbidden(*args, **kwargs):
        pytest.fail("unbound correction reached writer")

    monkeypatch.setattr(delivery, "c_write_batch", forbidden)
    with pytest.raises(PermissionError, match="legacy downgrade"):
        await delivery.deliver_job(
            store, relative=relative, job_sha256=unbound, permit=permit, attempt="unbound"
        )
    assert not list(store.review_root.glob("deliveries/*.started.json"))
