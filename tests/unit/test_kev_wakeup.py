import hashlib
import json

import pytest

from pipeline.cycle import run_checked_cycle
from pipeline.ingest import SourceFact
from pipeline.kev_cycle import prepare_kev_cycle
from pipeline.kev_wakeup import KevWakeupError, wake_waiting_kev
from tests.unit.test_cve_related_selection import setup as setup
from tests.unit.test_kev_cycle import options_for
from tests.unit.test_persistent_quality import session as session


def waiting(session, tmp_path, setup):
    record, args = options_for(session, tmp_path, setup)
    cna = setup[1]
    cna.processed = False
    session.commit()
    args["target_sha256"] = "a" * 64
    path, sha = prepare_kev_cycle(**args)
    assert json.loads(args["store"].read_review(path, sha))["state"] == "INCOMPLETE"
    cna.processed = True
    session.commit()
    return cna, dict(
        session=session,
        record_ids=(cna.id,),
        source=args["source"],
        target_sha256="a" * 64,
        cycle_receipt_sha256="b" * 64,
        raw_store=args["raw_store"],
        store=args["store"],
    )


def test_wakes_and_repeated_cycle_keeps_original_prepared_job(session, tmp_path, setup):
    _, args = waiting(session, tmp_path, setup)
    first = wake_waiting_kev(**args)
    report = json.loads(args["store"].read_review(first["path"], first["sha256"]))
    assert report["records"][0]["state"] == "CHECKED_JOB_READY"
    second = wake_waiting_kev(**args)
    later = json.loads(args["store"].read_review(second["path"], second["sha256"]))
    assert later["records"][0]["state"] == "ALREADY_PREPARED"
    assert later["records"][0]["job_sha256"] == report["records"][0]["job_sha256"]


@pytest.mark.parametrize("quality_state", ["REVIEW", "REJECT"])
def test_quality_result_is_not_ack_and_later_preparation_can_complete(
    session, tmp_path, setup, monkeypatch, quality_state
):
    import pipeline.delivery as delivery

    _, args = waiting(session, tmp_path, setup)
    original = delivery._quality_report

    def quality(store, job):
        report = original(store, job)
        report["state"] = quality_state
        report["issues"].append({"level": quality_state, "code": "SYNTHETIC_COHORT_QUALITY_CASE"})
        return report

    monkeypatch.setattr(delivery, "_quality_report", quality)
    ref = wake_waiting_kev(**args)
    row = json.loads(args["store"].read_review(ref["path"], ref["sha256"]))["records"][0]
    assert row["state"] == row["quality_state"] == quality_state
    report = json.loads(args["store"].read_review(row["quality_report_path"], row["quality_report_sha256"]))
    assert report["state"] == quality_state
    assert not list(args["store"].review_root.glob("kev-prepared/*.json"))
    assert not list(args["store"].review_root.glob("kev-wakeups/*.failed.json"))
    monkeypatch.setattr(delivery, "_quality_report", original)
    done = wake_waiting_kev(**args)
    completed = json.loads(args["store"].read_review(done["path"], done["sha256"]))["records"][0]
    assert completed["state"] == "CHECKED_JOB_READY"
    repeated = wake_waiting_kev(**args)
    replay = json.loads(args["store"].read_review(repeated["path"], repeated["sha256"]))["records"][0]
    assert replay["state"] == "ALREADY_PREPARED" and replay["job_sha256"] == completed["job_sha256"]


def test_wakeup_permission_failure_still_retains_failed_scene(session, tmp_path, setup, monkeypatch):
    _, args = waiting(session, tmp_path, setup)

    def forbidden(*args, **kwargs):
        raise PermissionError("synthetic authorization failure")

    monkeypatch.setattr("pipeline.kev_wakeup.prepare_cves", forbidden)
    with pytest.raises(KevWakeupError) as error:
        wake_waiting_kev(**args)
    assert isinstance(error.value.__cause__, PermissionError)
    assert not list(args["store"].review_root.glob("kev-prepared/*.json"))
    assert list(args["store"].review_root.glob("kev-wakeups/*.failed.json"))


def test_other_target_waiting_is_not_consumed(session, tmp_path, setup):
    _, args = waiting(session, tmp_path, setup)
    args["target_sha256"] = "c" * 64
    assert wake_waiting_kev(**args)["records"] == 0
    assert not list(args["store"].review_root.glob("kev-prepared/*.json"))


def test_pointer_tamper_and_unknown_fault_are_not_acknowledged(session, tmp_path, setup, monkeypatch):
    _, args = waiting(session, tmp_path, setup)

    def broken(*args, **kwargs):
        raise RuntimeError("synthetic wakeup fault")

    monkeypatch.setattr("pipeline.kev_wakeup.prepare_cves", broken)
    with pytest.raises(RuntimeError):
        wake_waiting_kev(**args)
    assert list(args["store"].review_root.glob("kev-wakeups/*.failed.json"))
    assert not list(args["store"].review_root.glob("kev-prepared/*.json"))
    pointer = next(args["store"].review_root.glob("kev-waiting/*/*.json"))
    pointer.write_bytes(b"{}")
    with pytest.raises(KevWakeupError):
        wake_waiting_kev(**args)


@pytest.mark.asyncio
@pytest.mark.parametrize("incoming_kind", ["CNA", "NVD"])
async def test_successful_cna_cycle_automatically_wakes_registered_waiting(
    session, tmp_path, setup, monkeypatch, incoming_kind
):
    cna, args = waiting(session, tmp_path, setup)
    incoming = cna if incoming_kind == "CNA" else setup[2]
    acquisition = (
        args["source"]
        if incoming_kind == "CNA"
        else SourceFact(
            id=setup[3].code,
            name=setup[3].name,
            kind="api",
            category="cve",
            base_url="https://fixture.invalid/nvd",
        )
    )
    receipt = {
        "target_sha256": "a" * 64,
        "source_code": acquisition.id,
        "outcome": "A_TRANSACTION_COMMITTED",
        "result": {"status": "completed"},
        "references_complete": True,
        "records": [
            {
                "id": str(incoming.id),
                "sha256": incoming.content_hash,
                "status": "processed",
                "processed": True,
            }
        ],
    }
    path = args["store"].write_json("cycles/late-cna.completed.json", receipt)
    sha = hashlib.sha256(path.read_bytes()).hexdigest()

    async def completed(*args, **kwargs):
        return receipt, "cycles/late-cna.completed.json", sha

    monkeypatch.setattr("pipeline.cycle.run_cycle", completed)
    result = await run_checked_cycle(
        session,
        source_code=acquisition.id,
        batch="late",
        target_sha256="a" * 64,
        source=acquisition,
        delivery_source=args["source"],
        raw_store=args["raw_store"],
        store=args["store"],
        repo_root=".",
        contextual_cvss=True,
        wake_waiting_kev=True,
    )
    assert result["state"] == "CHECKED_JOB_READY"
    report = json.loads(
        args["store"].read_review(result["kev_wakeup"]["path"], result["kev_wakeup"]["sha256"])
    )
    assert report["records"][0]["state"] == "CHECKED_JOB_READY"
