"""Synthetic scope comparisons; not human applicability ground truth."""

import copy
import hashlib
import json
from datetime import UTC, datetime, timedelta

import pytest

from pipeline.contracts import Evidence
from pipeline.enrich.cpe import CNA_CPE_PROJECTION_PARSER
from pipeline.enrich.cpe_applicability import compare_contexts, comparison_cache_info, context_from_raw
from pipeline.enrich.cpe_migration import prepare_cpe_migration
from pipeline.enrich.cve import parse_cna, parse_nvd
from pipeline.enrich.increment import advance_cve
from pipeline.enrich.reparse import state_digest
from pipeline.enrich.resolver import FactAssertion, resolve_cve
from pipeline.ingest import DeliveryBatch, SourceFact
from pipeline.quality import audit_batch
from pipeline.storage import EvidenceStore

ID = "CVE-2026-12345"
CPE = "cpe:2.3:a:synthetic:package:*:*:*:*:*:*:*:*"
STAMP = datetime(2026, 1, 1, tzinfo=UTC)
SOURCE = SourceFact(
    id="cna", name="Synthetic CNA", kind="api", category="cve", base_url="https://fixture.invalid"
)


def cna(publisher="a", status="affected", *, version="1.5.0", upper=None, scheme="semver", cpe=CPE):
    entry = {"version": version, "versionType": scheme, "status": status}
    if upper is not None:
        entry["lessThan"] = upper
    return {
        "dataVersion": "5.1",
        "cveMetadata": {"cveId": ID, "state": "PUBLISHED", "dateUpdated": STAMP.isoformat()},
        "containers": {
            "cna": {
                "providerMetadata": {"orgId": publisher},
                "title": "Synthetic",
                "affected": [
                    {"vendor": "synthetic", "product": "package", "cpes": [cpe], "versions": [entry]}
                ],
            }
        },
    }


def bind(payload, *, format="cna", store=None):
    raw = json.dumps(payload).encode()
    sha = hashlib.sha256(raw).hexdigest()
    if store is not None:
        store.put_raw(raw)
    evidence = Evidence(
        source_id="cna" if format == "cna" else "nvd",
        raw_sha256=sha,
        captured_at=STAMP,
        parser_version=CNA_CPE_PROJECTION_PARSER if format == "cna" else "pipeline-nvd-v1",
        locator="https://fixture.invalid/raw",
    )
    return context_from_raw(raw, format=format, evidence=evidence)


def assertion(binding):
    raw = json.dumps(binding.payload).encode()
    fact = (
        parse_cna(raw, include_patch_evidence=True, include_cpe_evidence=True)
        if binding.format == "cna"
        else parse_nvd(raw)
    )
    return FactAssertion(fact=fact, evidence=binding.evidence, cpe_context=binding)


def nvd(configurations):
    return {"cve": {"id": ID, "lastModified": STAMP.isoformat(), "configurations": configurations}}


def test_same_base_string_keeps_two_ranges_and_never_projects_unbounded_list(tmp_path):
    matches = [
        {"criteria": CPE, "vulnerable": True, "versionEndExcluding": "1.0.0"},
        {
            "criteria": CPE,
            "vulnerable": True,
            "versionStartIncluding": "2.0.0",
            "versionEndExcluding": "3.0.0",
        },
    ]
    binding = bind(nvd([{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": matches}]}]), format="nvd")
    assert binding.payload["cve"]["configurations"][0]["nodes"][0]["cpeMatch"] == matches
    result = compare_contexts((binding,))
    assert result["evidence_quality"] == "VALID" and result["relation"] == "UNKNOWN"
    resolved = resolve_cve((assertion(binding),))
    assert resolved.c_projection["cpe_matches"] == [] and not resolved.c_projection["enrichment_steps"]["cpe"]


def test_and_hardware_false_flag_and_negation_stay_in_source_tree():
    payload = nvd(
        [
            {
                "operator": "AND",
                "nodes": [
                    {"operator": "OR", "negate": False, "cpeMatch": [{"criteria": CPE, "vulnerable": True}]},
                    {
                        "operator": "OR",
                        "negate": True,
                        "cpeMatch": [{"criteria": CPE.replace(":a:", ":h:"), "vulnerable": False}],
                    },
                ],
            }
        ]
    )
    binding = bind(payload, format="nvd")
    assert binding.payload == payload
    assert compare_contexts((binding,))["relation"] == "UNKNOWN"
    assert compare_contexts((binding,))["conflicts"] == []


@pytest.mark.parametrize(
    "other",
    [CPE.replace(":synthetic:", ":synthetic_other:"), CPE.replace(":*:*:*:*:*:*:*:*", ":*:-:*:*:*:*:*:*")],
)
def test_unknown_alias_or_na_update_not_normalized(other):
    result = compare_contexts((bind(cna()), bind(cna("b", cpe=other))))
    assert result["relation"] == "UNKNOWN" and not result["conflicts"]


@pytest.mark.parametrize("scheme,version", [("custom", "1.5.0-h3"), ("semver", "1.5.0-rc1")])
def test_unsupported_ordering_stops_inference(scheme, version):
    result = compare_contexts((bind(cna(scheme=scheme, version=version)), bind(cna("b", "unaffected"))))
    assert result["relation"] == "UNKNOWN"
    assert "CUSTOM_VERSION_OR_STATUS_NOT_COMPARABLE" in result["reasons"]


def test_interval_and_point_explicit_opposite_status_are_a_real_conflict():
    result = compare_contexts(
        (bind(cna(version="1.0.0", upper="2.0.0")), bind(cna("b", "unaffected", version="1.5.0")))
    )
    assert result["relation"] == "CONFLICT" and result["coverage"]["overlapping_pairs"] == 1
    assert result["conflicts"][0]["left"]["pointer"].endswith("/versions/0")


def test_missing_point_is_not_unaffected_and_boundary_is_excluded():
    left = bind(cna(version="1.0.0", upper="2.0.0"))
    right = bind(cna("b", "unaffected", version="2.0.0"))
    result = compare_contexts((left, right))
    assert result["relation"] == "DIFFERENT_SCOPE" and not result["conflicts"]


def test_partial_proof_does_not_claim_complete_coverage():
    right = cna("b")
    right["containers"]["cna"]["affected"][0]["versions"].append(
        {"version": "1-h1", "versionType": "custom", "status": "affected"}
    )
    result = compare_contexts((bind(cna()), bind(right)))
    assert result["relation"] == "UNKNOWN" and not result["coverage"]["complete"]
    assert result["coverage"]["supported_claims"] == 2


def test_indexed_comparison_cache_reuses_content_without_capture_clock_changes():
    a, b = cna(), cna("b")
    versions = [{"version": f"1.{i}.0", "versionType": "semver", "status": "affected"} for i in range(1000)]
    for payload in (a, b):
        payload["containers"]["cna"]["affected"][0]["versions"] = versions
    first, second = bind(a), bind(b)
    before = comparison_cache_info()
    result = compare_contexts((first, second))
    newer = first.model_copy(
        update={"evidence": first.evidence.model_copy(update={"captured_at": STAMP + timedelta(days=1)})}
    )
    assert compare_contexts((second, newer)) == result
    after = comparison_cache_info()
    assert after["hits"] >= before["hits"] + 1
    assert result["relation"] == "EQUIVALENT"
    assert result["coverage"]["candidate_pairs_examined"] < 5000


def test_unknown_valid_evidence_delivers_other_fields_and_tampering_rejects(tmp_path):
    store = EvidenceStore(tmp_path)
    payload = cna(scheme="custom", version="1.5.0-h1")
    row = assertion(bind(payload, store=store))
    resolved = resolve_cve((row,))
    batch = DeliveryBatch(source=SOURCE, cves=(resolved,))
    report = audit_batch(store, batch, scoped_sources=True, assess_utilization=True)
    assert report["state"] == "AUTOMATED_READY"
    entry = report["objects"][0]
    assert entry["cpe_applicability"]["relation"] == "UNKNOWN"
    assert resolved.c_projection["title"] == "Synthetic" and resolved.c_projection["cpe_matches"] == []
    assert (
        next(f for f in entry["fields"] if f["field"] == "cpe_matches")["reason"]
        == "APPLICABILITY_RETAINED_FLAT_PROJECTION_DISABLED"
    )
    altered = copy.deepcopy(row.cpe_context.payload)
    altered["containers"]["cna"]["affected"][0]["versions"][0]["version"] = "changed"
    bad = row.model_copy(update={"cpe_context": row.cpe_context.model_copy(update={"payload": altered})})
    bad_resolved = resolve_cve((bad,))
    assert (
        audit_batch(
            store,
            DeliveryBatch(source=SOURCE, cves=(bad_resolved,)),
            scoped_sources=True,
            assess_utilization=True,
        )["state"]
        == "REJECT"
    )


def test_true_conflict_keeps_review_and_source_proof(tmp_path):
    store = EvidenceStore(tmp_path)
    payload = cna(version="1.0.0", upper="2.0.0")
    payload["containers"]["adp"] = [cna("b", "unaffected")["containers"]["cna"]]
    resolved = resolve_cve((assertion(bind(payload, store=store)),))
    report = audit_batch(
        store, DeliveryBatch(source=SOURCE, cves=(resolved,)), scoped_sources=True, assess_utilization=True
    )
    assert report["state"] == "REVIEW"
    assert any(i["code"] == "CPE_APPLICABILITY_EXPLICIT_STATUS_CONFLICT" for i in report["issues"])


def test_legacy_bytes_and_version_migration_guard():
    contextual = assertion(bind(cna()))
    legacy = contextual.model_copy(update={"cpe_context": None})
    assert "cpe_context" not in json.loads(legacy.model_dump_json())
    state = advance_cve(None, resolve_cve((legacy,)))
    with pytest.raises(ValueError, match="explicit CPE policy migration"):
        advance_cve(state, resolve_cve((contextual,)))
    new = advance_cve(None, resolve_cve((contextual,)))
    assert advance_cve(new, resolve_cve((contextual,))) == new
    newer_evidence = contextual.evidence.model_copy(update={"captured_at": STAMP + timedelta(days=1)})
    recaptured = contextual.model_copy(
        update={
            "evidence": newer_evidence,
            "cpe_context": contextual.cpe_context.model_copy(update={"evidence": newer_evidence}),
        }
    )
    assert advance_cve(new, resolve_cve((recaptured,))) == new


def test_invalid_raw_is_not_unknown_evidence():
    binding = bind(cna())
    with pytest.raises(ValueError, match="hash"):
        context_from_raw(b"{}", format="cna", evidence=binding.evidence)


def test_explicit_migration_preserves_facts_evidence_and_old_state():
    binding = bind(cna())
    contextual = assertion(binding)
    legacy = contextual.model_copy(update={"cpe_context": None})
    state = advance_cve(None, resolve_cve((legacy,)))
    original = state.model_dump_json()
    raw = json.dumps(binding.payload).encode()
    seen = []

    def read_raw(sha):
        seen.append(sha)
        assert sha == binding.evidence.raw_sha256
        return raw

    plan = prepare_cpe_migration(state, expected_sha256=state_digest(state), read_raw=read_raw)
    assert seen == [binding.evidence.raw_sha256]
    assert state.model_dump_json() == original
    assert plan.previous_state_sha256 == state_digest(state)
    assert plan.proposed_state_sha256 == state_digest(plan.proposed_state)
    assert plan.proposed_state.assertions == (contextual,)
    assert plan.proposed_state.c_projection["cpe_matches"] == []
    assert plan.proposed_state.c_projection["title"] == state.c_projection["title"]
    assert set(plan.changed_projection_fields) <= {"cpe_matches", "enrichment_steps"}
    assert plan.database_written is False
    assert advance_cve(plan.proposed_state, resolve_cve((contextual,))) == plan.proposed_state
    assert prepare_cpe_migration(state, expected_sha256=state_digest(state), read_raw=read_raw) == plan
    with pytest.raises(ValueError, match="no legacy"):
        prepare_cpe_migration(
            plan.proposed_state,
            expected_sha256=plan.proposed_state_sha256,
            read_raw=read_raw,
        )


@pytest.mark.parametrize("failure", ["stale_state", "corrupt_raw", "missing_raw"])
def test_migration_requires_exact_prior_and_retained_raw(failure):
    contextual = assertion(bind(cna()))
    legacy = contextual.model_copy(update={"cpe_context": None})
    state = advance_cve(None, resolve_cve((legacy,)))

    def read_raw(sha):
        if failure == "missing_raw":
            raise FileNotFoundError(sha)
        if failure == "stale_state":
            pytest.fail("stale prior state must stop before evidence access")
        return b"{}"

    with pytest.raises((ValueError, FileNotFoundError)):
        prepare_cpe_migration(
            state,
            expected_sha256="0" * 64 if failure == "stale_state" else state_digest(state),
            read_raw=read_raw,
        )


def test_migration_does_not_accept_unbound_or_other_identity_context():
    binding = bind(cna())
    contextual = assertion(binding)
    state = advance_cve(None, resolve_cve((contextual,)))
    bad = state.assertions[0].cpe_context.model_copy(update={"payload": {}})
    altered = state.model_copy(
        update={"assertions": (state.assertions[0].model_copy(update={"cpe_context": bad}),)}
    )
    with pytest.raises(ValueError):
        prepare_cpe_migration(
            altered,
            expected_sha256=state_digest(state),
            read_raw=lambda sha: json.dumps(binding.payload).encode(),
        )
