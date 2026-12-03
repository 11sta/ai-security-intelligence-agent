"""Synthetic approved-baseline admission on the existing isolated restricted C PG."""

from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from pipeline.adoption import _read, business_fingerprint, prepare_adoption
from pipeline.contracts import Evidence
from pipeline.delivery import DeliveryJob, deliver_job, save_job
from pipeline.enrich.cve import CveFact
from pipeline.enrich.github_patch import parse_github_patch
from pipeline.enrich.kev_check import check_retained_catalog
from pipeline.enrich.resolver import FactAssertion, resolve_cve
from pipeline.handover import fingerprint
from pipeline.ingest import (
    DeliveryBatch,
    SourceFact,
    WritePermit,
    batch_digest,
    database_fingerprint,
    write_batch,
)
from pipeline.storage import EvidenceStore


async def check_approved_adoption(models: Any, database: Any, admin: Any, *, target: str) -> str:
    source = SourceFact(
        id="synthetic_approved_adoption",
        name="Synthetic approved offline dataset",
        kind="api",
        category="cve",
        base_url="https://fixture.invalid/adoption",
    )
    ids = ("CVE-2026-89101", "CVE-2026-89102")
    catalog = json.dumps(
        {
            "catalogVersion": "fixture-approved-v1",
            "dateReleased": "2026-01-02T00:00:00Z",
            "count": 1,
            "vulnerabilities": [{"cveID": ids[0]}],
        }
    ).encode()
    receipt = check_retained_catalog(
        catalog, expected_sha256=hashlib.sha256(catalog).hexdigest(), identities=ids
    )
    records = []
    raws = []
    for i, identity in enumerate(ids):
        ghid = ("GHSA-2222-3333-4444", "GHSA-5555-6666-7777")[i]
        raw = json.dumps(
            {
                "cve_id": identity,
                "ghsa_id": ghid,
                "updated_at": "2026-01-03T00:00:00Z",
                "withdrawn_at": None,
                "vulnerabilities": [
                    {
                        "package": {"name": "package", "ecosystem": "pip"},
                        "first_patched_version": "3.13.0rc0",
                        "vulnerable_version_range": "<3.13.0rc0",
                    }
                ],
            }
        ).encode()
        raws.append(raw)
        cna = CveFact(
            cve_id=identity,
            authority="CNA",
            title="Synthetic CNA identity",
            description="CNA affected <3.14.0",
            affected_versions=("package: <3.14.0",),
            modified_at=datetime(2026, 1, 1, tzinfo=UTC),
        )
        gh = parse_github_patch(raw, cve_id=identity, ghsa_id=ghid)
        kev = CveFact(
            cve_id=identity,
            authority="KEV",
            kev_listed=receipt.members[identity],
            kev_catalog_version=receipt.catalog_version,
            kev_released_at=receipt.catalog_released_at,
        )
        assertions = []
        for fact, upstream, raw_sha in (
            (cna, "synthetic_cna", "a" * 64),
            (gh, "synthetic_github", hashlib.sha256(raw).hexdigest()),
            (kev, "synthetic_kev", receipt.raw_sha256),
        ):
            assertions.append(
                FactAssertion(
                    fact=fact,
                    evidence=Evidence(
                        source_id=upstream,
                        raw_sha256=raw_sha,
                        captured_at=receipt.started_at,
                        parser_version="synthetic",
                        locator="https://fixture.invalid/raw",
                    ),
                )
            )
        records.append(resolve_cve(tuple(assertions)))
    batch = DeliveryBatch(source=source, cves=tuple(records), kev_check=receipt)
    with Session(admin) as session, session.begin():
        session.add(
            models.Source(
                **source.model_dump(),
                enabled=False,
                cursor={"offline_dataset": {"synthetic": True}},
                parser_config={},
            )
        )
        for record in records:
            session.add(
                models.CveRecord(
                    **record.c_projection, enriched_at=datetime(2026, 1, 4, tzinfo=UTC)
                )
            )
        session.flush()
        session.execute(
            text(
                "UPDATE public.cves SET kev_checked_at=:stamp WHERE cve_id=ANY(CAST(:ids AS text[]))"
            ),
            {"stamp": receipt.checked_at, "ids": list(ids)},
        )

    async def snapshot():
        async with database.session_scope() as session:
            await session.execute(
                text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            )
            return await _read(session)

    async def prepare(rows):
        async with database.session_scope() as session:
            await session.execute(
                text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            )
            return await prepare_adoption(
                session,
                database_fingerprint=database_fingerprint(target),
                source_id=source.id,
                identities=ids,
                approved_package_sha256="b" * 64,
                approved_rows=rows,
            )

    def permit(plan=None):
        return WritePermit(
            approved=True,
            approved_batch_sha256=batch_digest(batch),
            database_fingerprint=database_fingerprint(target),
            indexer_quiescent=True,
            adoption_plan=plan,
            adoption_sha256=fingerprint(plan.model_dump(mode="json")) if plan is not None else None,
        )

    original = await snapshot()
    assert original["documents"], "existing synthetic document required for timestamp regression"
    equivalent = deepcopy(original)
    for row in equivalent["documents"]:
        row["ingested_at"] = (
            datetime.fromisoformat(row["ingested_at"])
            .astimezone(timezone(timedelta(hours=8)))
            .isoformat()
        )
    assert business_fingerprint(equivalent) == business_fingerprint(original)
    await prepare(equivalent)
    changed = deepcopy(equivalent)
    changed["documents"][0]["ingested_at"] = (
        datetime.fromisoformat(changed["documents"][0]["ingested_at"]) + timedelta(microseconds=1)
    ).isoformat()
    try:
        await prepare(changed)
    except ValueError as exc:
        assert "differs from approved" in str(exc)
    else:
        raise AssertionError("different ingestion instant accepted")
    assert business_fingerprint(await snapshot()) == business_fingerprint(original)
    # Deliberately inconsistent synthetic source count: core writer changes it.
    # The final all-field guard must roll acceptance metadata back too.
    with admin.begin() as connection:
        connection.execute(
            text("UPDATE public.sources SET doc_count=1 WHERE id=:id"), {"id": source.id}
        )
    poisoned = await snapshot()
    poisoned_plan = await prepare(poisoned)
    try:
        await write_batch(batch, permit=permit(poisoned_plan))
    except ValueError as exc:
        assert "altered an approved" in str(exc)
    else:
        raise AssertionError("approved business-field mutation accepted")
    assert business_fingerprint(await snapshot()) == business_fingerprint(poisoned)
    with admin.begin() as connection:
        connection.execute(
            text("UPDATE public.sources SET doc_count=0 WHERE id=:id"), {"id": source.id}
        )
    assert business_fingerprint(await snapshot()) == business_fingerprint(original)
    plan = await prepare(original)
    blocker = admin.connect()
    transaction = blocker.begin()
    try:
        blocker.execute(text("SELECT pg_advisory_xact_lock(1095780695,1)"))
        try:
            await write_batch(batch, permit=permit(plan))
        except RuntimeError as exc:
            assert "busy" in str(exc)
        else:
            raise AssertionError("offline acceptance bypassed held gate")
        assert business_fingerprint(await snapshot()) == business_fingerprint(original)
    finally:
        transaction.rollback()
        blocker.close()
    store = EvidenceStore(Path("/app/data/pipeline-review/approved-adoption"))
    relative, digest = save_job(store, DeliveryJob(batch=batch, document_versions=()))
    result = await deliver_job(
        store, relative=relative, job_sha256=digest, permit=permit(plan), attempt="accept"
    )
    assert result["counts"]["cve_unchanged"] == 2
    accepted = await snapshot()
    assert business_fingerprint(accepted, accepted_source=source.id) == business_fingerprint(
        original
    )
    state = next(r["cursor"] for r in accepted["sources"] if r["id"] == source.id)[
        "a_cve_delivery_versions"
    ]
    assert all(
        {a["fact"]["authority"] for a in value["assertions"]} == {"CNA", "GHSA", "KEV"}
        for value in state.values()
    )
    await write_batch(batch, permit=permit(plan))
    assert business_fingerprint(await snapshot()) == business_fingerprint(accepted)
    await write_batch(batch, permit=permit())
    assert business_fingerprint(await snapshot()) == business_fingerprint(accepted)
    with admin.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT cve_id,fixed_versions,modified_at,kev_checked_at FROM public.cves WHERE cve_id=ANY(CAST(:ids AS text[])) ORDER BY cve_id"
            ),
            {"ids": list(ids)},
        ).all()
    assert all(
        r[1] == ["package: 3.13.0rc0"]
        and r[2] == datetime(2026, 1, 1, tzinfo=UTC)
        and r[3] == receipt.checked_at
        for r in rows
    )
    return "GH repair source/version separate from CNA -> explicit offline acceptance/Job/unchanged all business fields/rollback/two transactions/replay"
