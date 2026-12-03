"""Synthetic scoped vendor repairs, source ledger and evidence quality guards."""

import hashlib
from datetime import UTC, datetime

import pytest

from pipeline.contracts import Evidence
from pipeline.enrich.cve import CveFact, source_version_time
from pipeline.enrich.increment import advance_cve, state_resolution
from pipeline.enrich.nvidia_patch import NVIDIA_REPAIR_PARSER, parse_nvidia_repairs
from pipeline.enrich.resolver import FactAssertion, resolve_cve
from pipeline.parsers.nvidia_md import NvidiaBulletinError
from pipeline.quality import _assertion
from tests.unit.test_cve_increment import assertion
from tests.unit.test_nvidia_md import _aff, _bulletin, _cve

CVE = "CVE-2026-12345"


def repair(*, updated="26.04", day="2026-09-08", products=("Triton",)):
    raw = _bulletin(
        cve_rows=[_cve(CVE, "7.5", "HIGH", 862)],
        affected_rows=[_aff(CVE, product, "0.0-26.03", updated) for product in products],
        updated=f"Updated {day}\n\n",
    )
    evidence = Evidence(
        source_id="nvidia_psirt",
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        captured_at=datetime(2026, 10, 18, tzinfo=UTC),
        parser_version=NVIDIA_REPAIR_PARSER,
        locator="https://raw.githubusercontent.com/NVIDIA/product-security/"
        + "a" * 40
        + "/2026/5875/5875.md",
    )
    facts = parse_nvidia_repairs(raw, evidence=evidence)
    return raw, evidence, facts


def claim(**kwargs):
    _, evidence, facts = repair(**kwargs)
    return FactAssertion(fact=facts[0], evidence=evidence)


def test_literal_product_scope_and_no_invented_cna_timestamp():
    raw, evidence, facts = repair(products=("Triton", "Triton enterprise"))
    result = resolve_cve((assertion(title="CNA identity"), FactAssertion(fact=facts[0], evidence=evidence)))
    assert len(result.c_projection["fixed_versions"]) == 2
    assert "Triton [Linux; affected: 0.0-26.03]: 26.04" in result.c_projection["fixed_versions"]
    assert result.c_projection["title"] == "CNA identity"
    assert result.c_projection["modified_at"] == datetime(2026, 1, 1, tzinfo=UTC)
    assert source_version_time(facts[0]) is None
    issues = []
    _assertion(FactAssertion(fact=facts[0], evidence=evidence), raw, issues)
    assert not issues


def test_missing_vendor_keeps_last_fact_and_calendar_versions_reject_regression():
    original = resolve_cve((assertion(), claim()))
    state = advance_cve(None, original)
    assert advance_cve(state, original) == state
    assert advance_cve(state, resolve_cve((assertion(),))) == state
    newer = advance_cve(state, resolve_cve((claim(updated="26.05", day="2026-09-09"),)))
    assert advance_cve(newer, original) == newer
    assert state_resolution(newer).c_projection["fixed_versions"][0].endswith(": 26.05")
    with pytest.raises(ValueError, match="same source version"):
        advance_cve(state, resolve_cve((claim(updated="26.06"),)))


def test_existing_repair_not_overwritten_and_conflict_retained():
    cna = assertion(fixed_versions=("CNA package: 1.1",))
    result = resolve_cve((cna, claim()))
    assert result.c_projection["fixed_versions"] == ["CNA package: 1.1"]
    assert any("distinct NVIDIA" in decision for decision in result.decisions)
    assert len(result.assertions) == 2


@pytest.mark.parametrize("value", ["", "N/A", "pending", "not available"])
def test_unknown_update_not_a_known_patch(value):
    assert repair(updated=value)[2] == ()


@pytest.mark.parametrize("value", ["26.04 or later", "<26.04", "26.04/26.05", "26.04 - 27.0"])
def test_ambiguous_repair_requires_supported_parser(value):
    with pytest.raises(ValueError):
        repair(updated=value)


def test_tampered_repair_rejected_by_raw_replay_and_authority_guard():
    raw, evidence, _ = repair()
    forged = claim(updated="26.05").fact
    issues = []
    _assertion(FactAssertion(fact=forged, evidence=evidence), raw, issues)
    assert issues == [{"level": "REJECT", "code": "NVIDIA_REPAIR_DIFFERS_FROM_RAW"}]
    for fields in ({"authority": "CNA"}, {"title": "spoof"}, {"modified_at": datetime.now(UTC)}):
        with pytest.raises(ValueError):
            CveFact.model_validate(forged.model_copy(update=fields).model_dump())


def test_legacy_serialization_has_no_new_default_keys():
    data = assertion().fact.model_dump(mode="json")
    assert not set(data).intersection({"nvidia_bulletin", "nvidia_updated_on", "nvidia_fixes"})


def test_short_update_row_cannot_silently_disappear():
    raw, evidence, _ = repair()
    raw = raw.replace(b"| Triton | Linux | 0.0-26.03 | 26.04 |", b"| Triton | Linux |")
    with pytest.raises(NvidiaBulletinError, match="malformed NVIDIA security update row"):
        parse_nvidia_repairs(
            raw, evidence=evidence.model_copy(update={"raw_sha256": hashlib.sha256(raw).hexdigest()})
        )


def test_missing_day_duplicate_product_and_other_bulletin_rejected():
    with pytest.raises(ValueError):
        repair(products=("Triton", "Triton"))
    raw, evidence, _ = repair()
    raw = raw.replace(b"Updated 2026-09-08", b"Update unknown")
    with pytest.raises(ValueError, match="calendar"):
        parse_nvidia_repairs(
            raw, evidence=evidence.model_copy(update={"raw_sha256": hashlib.sha256(raw).hexdigest()})
        )
    first = claim()
    second = first.model_copy(
        update={"fact": first.fact.model_copy(update={"nvidia_bulletin": "nvidia-2026-9999"})}
    )
    with pytest.raises(ValueError, match="coordination"):
        resolve_cve((first, second))
    with pytest.raises(ValueError, match="independent NVIDIA"):
        advance_cve(advance_cve(None, resolve_cve((first,))), resolve_cve((second,)))
