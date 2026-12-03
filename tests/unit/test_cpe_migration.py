"""Explicit CPE upgrade approval is narrower than ordinary source advancement."""

import json

import pytest

from pipeline.delivery import DeliveryJob, deliver_job, save_job
from pipeline.enrich.cpe_migration import (
    CpeMigrationApproval,
    migration_digest,
    prepare_cpe_migration,
    validate_cpe_migration,
)
from pipeline.enrich.increment import advance_cve
from pipeline.enrich.reparse import state_digest
from pipeline.enrich.resolver import resolve_cve
from pipeline.ingest import DeliveryBatch, WritePermit, batch_digest, write_batch
from pipeline.storage import EvidenceStore
from tests.unit.test_cpe_applicability import ID, SOURCE, assertion, bind, cna


def pair():
    binding = bind(cna())
    current = assertion(binding)
    old = current.model_copy(update={"cpe_context": None})
    state = advance_cve(None, resolve_cve((old,)))
    plan = prepare_cpe_migration(
        state,
        expected_sha256=state_digest(state),
        read_raw=lambda sha: json.dumps(binding.payload).encode(),
    )
    return state, current, CpeMigrationApproval(plan=plan, plan_sha256=migration_digest(plan))


def test_valid_migration_binds_state_and_preserves_default_permit_bytes():
    state, current, approval = pair()
    target = validate_cpe_migration(state, approval)
    assert target.assertions == (current,)
    assert target.c_projection["cpe_matches"] == []
    permit = WritePermit(approved_batch_sha256="a" * 64, database_fingerprint="b" * 64)
    assert "cpe_policy_migrations" not in json.loads(permit.model_dump_json())
    explicit = permit.model_copy(update={"cpe_policy_migrations": {ID: approval}})
    assert WritePermit.model_validate_json(explicit.model_dump_json()) == explicit


@pytest.mark.parametrize("change", ["fingerprint", "prior", "target", "delta", "fact", "evidence"])
def test_reject_changed_proposal_even_with_recomputed_fingerprint(change):
    state, _, approval = pair()
    plan = approval.plan
    if change == "fingerprint":
        approval = approval.model_copy(update={"plan_sha256": "0" * 64})
    else:
        if change == "prior":
            plan = plan.model_copy(update={"previous_state_sha256": "0" * 64})
        elif change == "target":
            plan = plan.model_copy(update={"proposed_state_sha256": "0" * 64})
        elif change == "delta":
            plan = plan.model_copy(update={"changed_projection_fields": ()})
        else:
            row = plan.proposed_state.assertions[0]
            if change == "fact":
                row = row.model_copy(update={"fact": row.fact.model_copy(update={"title": "Other"})})
            else:
                evidence = row.evidence.model_copy(update={"locator": "https://other.invalid"})
                row = row.model_copy(
                    update={
                        "evidence": evidence,
                        "cpe_context": row.cpe_context.model_copy(update={"evidence": evidence}),
                    }
                )
            target = advance_cve(None, resolve_cve((row,)))
            plan = plan.model_copy(
                update={"proposed_state": target, "proposed_state_sha256": state_digest(target)}
            )
        approval = CpeMigrationApproval(plan=plan, plan_sha256=migration_digest(plan))
    with pytest.raises(ValueError):
        validate_cpe_migration(state, approval)


def test_migration_operator_scope_is_exact():
    _, _, approval = pair()
    with pytest.raises(ValueError, match="identity/scope"):
        WritePermit(
            approved_batch_sha256="a" * 64,
            database_fingerprint="b" * 64,
            cpe_policy_migrations={"CVE-2026-99999": approval},
        )


@pytest.mark.asyncio
async def test_migration_cannot_enable_write_or_combine_correction_modes():
    _, current, approval = pair()
    batch = DeliveryBatch(source=SOURCE, cves=(resolve_cve((current,)),))
    permit = WritePermit(
        approved_batch_sha256="a" * 64,
        database_fingerprint="b" * 64,
        cpe_policy_migrations={ID: approval},
    )
    with pytest.raises(PermissionError, match="disabled"):
        await write_batch(batch, permit=permit)
    with pytest.raises(PermissionError, match="combine"):
        await write_batch(
            batch,
            permit=permit.model_copy(update={"approved": True, "cve_reparse_states": {ID: "c" * 64}}),
        )
    with pytest.raises(ValueError, match="scope differs"):
        await write_batch(DeliveryBatch(source=SOURCE), permit=permit.model_copy(update={"approved": True}))


@pytest.mark.asyncio
async def test_migration_delivery_cannot_use_unchecked_legacy_job(tmp_path):
    state, _, approval = pair()
    store = EvidenceStore(tmp_path)
    job = DeliveryJob(
        batch=DeliveryBatch(source=SOURCE, cves=(resolve_cve(state.assertions),)), document_versions=()
    )
    path, sha = save_job(store, job)
    permit = WritePermit(
        approved=True,
        approved_batch_sha256=batch_digest(job.batch),
        database_fingerprint="b" * 64,
        cpe_policy_migrations={ID: approval},
    )
    with pytest.raises(PermissionError, match="quality"):
        await deliver_job(store, relative=path, job_sha256=sha, permit=permit, attempt="unchecked")
