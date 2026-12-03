"""Context-aware scalar policy, raw binding, legacy compatibility and late evidence."""

from copy import deepcopy
from datetime import timedelta

import pytest

from pipeline.delivery import DeliveryJob, recompute_quality_report, save_checked_job
from pipeline.enrich.cve import parse_cna
from pipeline.enrich.cvss_selection import CVSS_GROUP, context_from_raw, select_cvss
from pipeline.enrich.fixes import CNA_PROJECTION_PARSER
from pipeline.enrich.increment import advance_cve, state_resolution
from pipeline.enrich.resolver import FactAssertion, resolve_cve
from pipeline.ingest import DeliveryBatch, SourceFact, prepare_delivery
from pipeline.persistence.models import Source, SourceRecord
from pipeline.quality import audit_batch
from pipeline.storage import EvidenceStore
from tests.unit.test_cve_related_selection import setup as setup
from tests.unit.test_cvss_field_review import encoded, evidence, multiple_valid_metrics
from tests.unit.test_persistent_quality import session as session


def assertion(value=None, *, day=0, contextual=True, store=None):
    value = deepcopy(value if value is not None else multiple_valid_metrics("cna"))
    from tests.unit.test_pipeline_quality import STAMP

    value["cveMetadata"]["dateUpdated"] = (STAMP + timedelta(days=day)).isoformat()
    raw = encoded(value)
    ev = evidence(raw).model_copy(update={"parser_version": CNA_PROJECTION_PARSER})
    if store is not None:
        store.put_raw(raw)
    row = FactAssertion(fact=parse_cna(raw), evidence=ev)
    if contextual:
        row = row.model_copy(update={"cvss_context": context_from_raw(raw, format="cna", evidence=ev)})
    return row


def single():
    value = multiple_valid_metrics("cna")
    value["containers"]["cna"]["metrics"] = value["containers"]["cna"]["metrics"][:1]
    return value


def batch(row):
    return DeliveryBatch(
        source=SourceFact(
            id=row.evidence.source_id,
            name="Synthetic",
            kind="api",
            category="cve",
            base_url="https://fixture.invalid",
        ),
        cves=(resolve_cve((row,)),),
    )


def test_ambiguous_scalar_is_explicit_unknown_and_other_fields_continue(tmp_path):
    store = EvidenceStore(tmp_path)
    row = assertion(store=store)
    result = batch(row)
    projection = prepare_delivery(result)["cves"][0]
    assert all(k in projection and projection[k] is None for k in CVSS_GROUP)
    assert projection["severity"] == "unknown" and projection["enrichment_steps"]["cvss"] is False
    assert projection["cwe_ids"] == ["CWE-79"]
    assert len(result.cves[0].assertions[0].fact.metrics) == 2
    report = audit_batch(store, result, scoped_sources=True, assess_utilization=True)
    assert report["state"] == "AUTOMATED_READY", report
    selection = report["objects"][0]["cvss_selection"][0]["selection"]
    assert (selection["state"], selection["operation"]) == ("AMBIGUOUS_SCENARIO", "CLEAR")
    path, digest = save_checked_job(store, DeliveryJob(batch=result, document_versions=()))
    job = DeliveryJob.model_validate_json(store.read_review(path, digest))
    assert recompute_quality_report(store, job)["state"] == "AUTOMATED_READY"


def test_legacy_assertions_keep_bytes_and_old_projection_gate():
    row = assertion(contextual=False)
    assert "cvss_context" not in row.model_dump() and "cvss_context" not in row.model_dump_json()
    with pytest.raises(ValueError, match="conflicting same-version"):
        resolve_cve((row,))


def test_single_and_equivalent_declarations_bind_complete_group():
    for value in (single(), multiple_valid_metrics("cna", duplicate=True)):
        row = assertion(value)
        selection = select_cvss(row.fact, row.cvss_context)
        assert selection.state == "SELECTED" and selection.operation == "SET"
        assert selection.selected_declaration_id in selection.declaration_ids
        assert batch(row).cves[0].c_projection["cvss_score"] == 9.8


@pytest.mark.parametrize("scenario", [None, [{"lang": "en", "value": "potentially overlapping scope"}]])
def test_missing_or_overlapping_scenarios_do_not_invent_applicability(scenario):
    value = multiple_valid_metrics("cna")
    value["containers"]["cna"]["metrics"][0]["scenarios"] = scenario
    row = assertion(value)
    assert select_cvss(row.fact, row.cvss_context).state == "AMBIGUOUS_SCENARIO"


def test_same_declared_context_conflict_remains_blocked():
    value = multiple_valid_metrics("cna")
    metrics = value["containers"]["cna"]["metrics"]
    metrics[1]["scenarios"] = metrics[0]["scenarios"]
    row = assertion(value)
    assert select_cvss(row.fact, row.cvss_context).state == "TRUE_CONFLICT"
    with pytest.raises(ValueError, match="same declared context"):
        batch(row)


def test_versions_are_incomparable_in_new_policy():
    value = multiple_valid_metrics("cna")
    entry = value["containers"]["cna"]["metrics"][1]
    metric = entry.pop("cvssV3_1")
    entry["cvssV3_0"] = {
        **metric,
        "version": "3.0",
        "vectorString": metric["vectorString"].replace("3.1", "3.0"),
    }
    row = assertion(value)
    assert select_cvss(row.fact, row.cvss_context).state == "INCOMPARABLE"
    assert batch(row).cves[0].c_projection["cvss_score"] is None


def test_late_ambiguity_clears_and_stale_or_duplicate_cannot_restore():
    first = resolve_cve((assertion(single()),))
    state = advance_cve(None, first)
    newer = resolve_cve((assertion(day=1),))
    changed = advance_cve(state, newer)
    assert all(changed.c_projection[k] is None for k in CVSS_GROUP)
    assert advance_cve(changed, newer) == changed
    assert advance_cve(changed, first) == changed
    assert state_resolution(changed).c_projection == newer.c_projection


def test_policy_cannot_be_downgraded_by_newer_legacy_delivery():
    state = advance_cve(None, resolve_cve((assertion(single()),)))
    incoming = resolve_cve((assertion(single(), day=1, contextual=False),))
    with pytest.raises(ValueError, match="downgrade"):
        advance_cve(state, incoming)


@pytest.mark.parametrize("mutation", ["scenario", "scope", "provider", "pointer", "drop"])
def test_rehashed_context_tampering_is_rejected_against_raw(tmp_path, mutation):
    store = EvidenceStore(tmp_path)
    row = assertion(store=store)
    context = deepcopy(row.cvss_context.context)
    declaration = context["declarations"][0]
    if mutation == "scenario":
        declaration["scenarios"][0]["value"] = "invented applicability"
    elif mutation == "scope":
        declaration["score_scope"] = "CVSS-BTE"
    elif mutation == "provider":
        declaration["provider"] = "other"
    elif mutation == "pointer":
        declaration["pointer"] = "/wrong"
    else:
        context["declarations"].pop()
    changed = row.model_copy(
        update={"cvss_context": row.cvss_context.model_copy(update={"context": context})}
    )
    try:
        result = batch(changed)
    except ValueError:
        return
    assert audit_batch(store, result)["state"] == "REJECT"


def test_invalid_score_does_not_authorize_clear():
    value = single()
    value["containers"]["cna"]["metrics"][0]["cvssV3_1"]["baseScore"] = 1.1
    raw = encoded(value)
    with pytest.raises(ValueError, match="invalid CVSS declaration"):
        context_from_raw(raw, format="cna", evidence=evidence(raw))


def test_base_score_scope_and_complete_bt_vector_are_distinct():
    from pipeline.enrich.cvss4 import base_score

    value = single()
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U"
    value["containers"]["cna"]["metrics"][0] = {
        "cvssV4_0": {"version": "4.0", "baseScore": base_score(vector), "vectorString": vector}
    }
    row = assertion(value)
    selection = select_cvss(row.fact, row.cvss_context)
    assert selection.score_scope == "CVSS-B"
    assert row.cvss_context.context["declarations"][0]["vector_scope"] == "CVSS-BT"
    assert batch(row).cves[0].c_projection["cvss_score"] == base_score(vector)


def test_same_source_legacy_policy_upgrade_is_not_silently_applied():
    state = advance_cve(None, resolve_cve((assertion(single(), contextual=False),)))
    with pytest.raises(ValueError, match="explicit CVSS policy migration"):
        advance_cve(state, resolve_cve((assertion(single()),)))


def test_plan_explicit_opt_in_keeps_old_bytes_and_uses_new_quality(tmp_path):
    from pipeline.enrich.batch import EnrichmentPlan, StructuredReference, enrich_plan

    store = EvidenceStore(tmp_path)
    row = assertion(store=store)
    digest = row.evidence.raw_sha256
    plan = EnrichmentPlan(
        source=batch(row).source,
        structured=(
            StructuredReference(
                raw_relative=f"{digest[:2]}/{digest}.bin", evidence=row.evidence, format="cna"
            ),
        ),
    )
    assert "contextual_cvss" not in plan.model_dump()
    with pytest.raises(ValueError, match="conflicting same-version"):
        enrich_plan(store, plan)
    result = enrich_plan(
        store, plan.model_copy(update={"contextual_cvss": True, "preflight_all_fields": True})
    )
    assert result["quality_state"] == "AUTOMATED_READY"
    assert result["c_cves"][0]["cvss_score"] is None


def test_persisted_preparation_uses_contextual_policy_only_when_requested(session, setup):
    from pipeline.cve_delivery import prepare_cves
    from tests.unit.test_pipeline_quality import STAMP

    options, _, _, _, _, add = setup
    source = session.get(Source, session.get(SourceRecord, options["source_record_ids"][0]).source_id)
    value = multiple_valid_metrics("cna")
    value["cveMetadata"]["dateUpdated"] = (STAMP + timedelta(days=1)).isoformat()
    record = add(source, value)
    options = {**options, "source_record_ids": (record.id,), "include_related_evidence": False}
    with pytest.raises(ValueError, match="conflicting same-version"):
        prepare_cves(session, **options)
    path, digest = prepare_cves(session, **options, contextual_cvss=True)
    job = DeliveryJob.model_validate_json(options["store"].read_review(path, digest))
    assert job.batch.cves[0].c_projection["cvss_score"] is None
    assert recompute_quality_report(options["store"], job)["state"] == "AUTOMATED_READY"


def test_empty_cna_allows_verified_nvd_fallback_but_ambiguous_cna_does_not():
    from pipeline.enrich.cve import parse_nvd

    value = multiple_valid_metrics("nvd", duplicate=True)
    raw = encoded(value)
    ev = evidence(raw).model_copy(update={"parser_version": "pipeline-nvd-v1", "source_id": "nvd"})
    nvd = FactAssertion(
        fact=parse_nvd(raw), evidence=ev, cvss_context=context_from_raw(raw, format="nvd", evidence=ev)
    )
    empty = single()
    empty["containers"]["cna"]["metrics"] = []
    resolved = resolve_cve((assertion(empty), nvd))
    assert resolved.c_projection["cvss_score"] == 9.8
    assert resolved.c_projection["enrichment_steps"]["cvss"] is True
    assert not any("conflicting NVD" in decision for decision in resolved.decisions)
    unresolved = resolve_cve((assertion(), nvd))
    assert unresolved.c_projection["cvss_score"] is None
    assert unresolved.c_projection["enrichment_steps"]["cvss"] is False
