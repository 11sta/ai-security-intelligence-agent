"""Old mathematically equivalent score labels, never a REVIEW downgrade."""

import json

import pytest

from pipeline.enrich.cvss_review import CveFieldReview, matches_retained_review, review_cve
from tests.unit.test_cvss_field_review import encoded, evidence, payload
from tests.unit.test_field_review_chain import root as root
from tests.unit.test_persistent_quality import session as session

VECTOR = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"


def current_review(*, threat="A", score=9.3):
    value = payload("cna")
    value["containers"]["cna"]["metrics"] = [
        {
            "cvssV4_0": {
                "version": "4.0",
                "vectorString": VECTOR + "/E:" + threat,
                "baseScore": score,
            },
            "scenarios": [{"lang": "en", "value": "Synthetic scenario"}],
        }
    ]
    raw = encoded(value)
    return review_cve(raw, format="cna", evidence=evidence(raw))


def old_receipt(current):
    saved = current.model_dump(mode="json")
    for metric in saved["metrics"]:
        metric.pop("calculated_vector", None)
        metric.pop("score_scope", None)
        metric.update(state="VALID_BASE", reason="BASE_VALIDATED")
    return saved


def test_equivalent_legacy_score_label_is_accepted_without_rewriting_receipt():
    current = current_review()
    saved = CveFieldReview.model_validate(old_receipt(current))
    before = saved.model_dump_json()
    assert saved != current
    assert matches_retained_review(saved, current)
    assert saved.model_dump_json() == before
    assert saved.handoff_state == current.handoff_state
    assert matches_retained_review(current, current)


@pytest.mark.parametrize(
    "mutation",
    ["score", "vector", "pointer", "source", "scenario", "reason", "review", "missing", "quality", "capture"],
)
def test_legacy_compatibility_does_not_mask_changed_facts_or_review(mutation):
    current = current_review()
    data = old_receipt(current)
    metric = data["metrics"][0]
    if mutation == "score":
        metric["declaration"]["cvssV4_0"]["baseScore"] = 9.2
    elif mutation == "vector":
        metric["declaration"]["cvssV4_0"]["vectorString"] += "/S:P"
    elif mutation == "pointer":
        metric["pointer"] = "/wrong"
    elif mutation == "source":
        data["evidence"]["source_id"] = "wrong"
    elif mutation == "scenario":
        metric["declaration"]["scenarios"][0]["value"] = "wrong"
    elif mutation == "reason":
        metric["reason"] = "BASE_SCORE_VECTOR_MISMATCH"
    elif mutation == "review":
        metric["state"] = "REVIEW"
    elif mutation == "missing":
        data["metrics"].clear()
    elif mutation == "quality":
        data["quality_state"] = "REVIEW"
    else:
        data["evidence"]["captured_at"] = "2026-01-01T00:00:01Z"
    assert not matches_retained_review(CveFieldReview.model_validate(data), current)


def test_legacy_base_receipt_accepts_independent_threat_calculation():
    current = current_review(threat="U", score=9.3)
    assert current.metrics[0].state == "VALID_BASE"
    assert current.metrics[0].calculated_vector != current.metrics[0].calculated_base
    assert matches_retained_review(CveFieldReview.model_validate(old_receipt(current)), current)


@pytest.mark.asyncio
async def test_persisted_legacy_equivalent_receipt_keeps_all_existing_record_checks(session, root):
    from sqlalchemy import select

    from pipeline.persistence.field_review import REVIEW_FIELD, require_review_receipt
    from pipeline.persistence.models import FieldAssertion, SourceRecord
    from pipeline.persistence.raw_store import RawEvidenceStore
    from pipeline.persistence.runner import IngestionRunner
    from tests.unit.test_field_review_chain import Capture, Fetch, parser, source

    src = source(session, "cna")
    current = current_review()
    value = payload("cna")
    value["containers"]["cna"]["metrics"] = [current.metrics[0].declaration]
    raw = encoded(value)
    runner = IngestionRunner(session, RawEvidenceStore(root / "r"), parser("cna"))
    result = await runner.run_source(src.code, Capture(src.code), Fetch(raw))
    assert result.status == "completed"
    record = session.scalar(select(SourceRecord))
    row = session.scalar(select(FieldAssertion).where(FieldAssertion.field_name == REVIEW_FIELD))
    stored = CveFieldReview.model_validate(row.value_json["review"])
    row.value_json = {**row.value_json, "review": old_receipt(stored)}
    session.commit()
    before = json.dumps(row.value_json, sort_keys=True)
    require_review_receipt(session, record, raw, format="cna")
    assert json.dumps(row.value_json, sort_keys=True) == before
    changed = dict(row.value_json)
    changed["source_record_id"] = "wrong"
    row.value_json = changed
    session.flush()
    with pytest.raises(ValueError, match="differs from raw or record"):
        require_review_receipt(session, record, raw, format="cna")


def test_equivalent_old_vector_label_is_accepted_but_false_review_is_not():
    current = current_review()
    old = current.model_dump(mode="json")
    old["metrics"][0].update(state="VALID_VECTOR", reason="VECTOR_VALIDATED")
    assert matches_retained_review(CveFieldReview.model_validate(old), current)
    old["metrics"][0].update(state="REVIEW", reason="BASE_SCORE_VECTOR_MISMATCH")
    assert not matches_retained_review(CveFieldReview.model_validate(old), current)


def test_threat_number_in_base_field_still_rejected():
    from pipeline.enrich.cvss4 import vector_score

    current = current_review(threat="U", score=vector_score(VECTOR + "/E:U"))
    assert current.quality_state == "REVIEW"
    assert current.metrics[0].reason == "BASE_SCORE_VECTOR_MISMATCH"
    assert current.available_fields.metrics == ()
