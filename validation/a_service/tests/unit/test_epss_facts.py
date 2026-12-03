"""Synthetic EPSS fields/daily versions; not manual labels or live scores."""

import gzip
from datetime import UTC, date, datetime

import pytest

from pipeline.contracts import Evidence
from pipeline.enrich.cve import CveFact
from pipeline.enrich.epss import EpssFact, parse_epss
from pipeline.enrich.resolver import EpssAssertion, FactAssertion, resolve_cve, resolve_epss
from pipeline.ingest import DeliveryBatch, SourceFact, prepare_delivery

IDENTITY = "CVE-2026-12345"


def fact(**changes):
    return EpssFact(
        **{
            "cve_id": IDENTITY,
            "score": 0.2,
            "percentile": 0.8,
            "score_date": date(2026, 1, 1),
            "model_version": "synthetic-v1",
            **changes,
        }
    )


def evidence(**changes):
    return Evidence(
        **{
            "source_id": "synthetic_epss",
            "raw_sha256": "a" * 64,
            "captured_at": datetime(2026, 2, 1, tzinfo=UTC),
            "parser_version": "synthetic-v1",
            "locator": "https://fixture.invalid/epss",
            **changes,
        }
    )


def assertion(item=None, proof=None):
    return EpssAssertion(fact=item or fact(), evidence=proof or evidence())


def cve(item=None, proof=None):
    return resolve_cve(
        (FactAssertion(fact=CveFact(cve_id=IDENTITY, authority="CNA"), evidence=evidence()),),
        epss=item,
        epss_evidence=proof,
    )


@pytest.mark.parametrize("field", ["score", "percentile"])
@pytest.mark.parametrize("value", [True, False, -0.01, 1.01, float("nan"), float("inf")])
def test_invalid_probabilities_refused(field, value):
    error = TypeError if isinstance(value, bool) else ValueError
    with pytest.raises(error):
        fact(**{field: value})


@pytest.mark.parametrize("value", [0.0, 1.0])
def test_zero_and_one_are_real_values_not_missing(value):
    item = fact(score=value, percentile=value)
    assert item.score == item.percentile == value
    result = cve(item, evidence())
    assert result.epss == item
    assert result.c_projection["epss_score"] == value
    assert result.c_projection["epss_percentile"] == value
    assert result.c_projection["epss_score_date"] == item.score_date
    assert result.c_projection["epss_model_version"] == item.model_version
    assert result.c_projection["enrichment_steps"]["epss"] is True
    assert cve().epss is None
    assert "epss_score" not in cve().c_projection


@pytest.mark.parametrize("model", ["", " ", " v1", "v1 ", "v1\n", "v\x001", "v\x7f1"])
def test_blank_edge_whitespace_and_control_model_refused(model):
    with pytest.raises(ValueError):
        fact(model_version=model)


def test_timestamp_is_optional_and_supplied_offset_day_is_preserved():
    assert fact().score_timestamp is None
    stamp = datetime.fromisoformat("2026-01-01T00:30:00+08:00")
    item = fact(score_timestamp=stamp)
    assert item.score_timestamp == stamp and item.score_date == date(2026, 1, 1)
    with pytest.raises(ValueError, match="date and timestamp disagree"):
        fact(score_timestamp=datetime(2026, 1, 2, tzinfo=UTC))
    with pytest.raises(ValueError):
        # Deliberately remove the explicit timezone to test the rejection path.
        fact(score_timestamp=datetime(2026, 1, 1, tzinfo=UTC).replace(tzinfo=None))


def test_latest_day_not_highest_score_model_name_or_capture_time():
    older = assertion(
        fact(score=0.9, model_version="z-old"),
        evidence(captured_at=datetime(2026, 3, 1, tzinfo=UTC)),
    )
    newer = assertion(fact(score=0.0, score_date=date(2026, 1, 2), model_version="a-new"))
    original = (older.model_dump_json(), newer.model_dump_json())
    for history in ((older, newer), (newer, older)):
        assert resolve_epss(history) == newer
    assert original == (older.model_dump_json(), newer.model_dump_json())


@pytest.mark.parametrize(
    "changes",
    [
        {"score": 0.3},
        {"percentile": 0.9},
        {"model_version": "synthetic-v2"},
        {"score_timestamp": datetime(2026, 1, 1, tzinfo=UTC)},
    ],
)
def test_same_day_conflict_not_resolved_by_capture_or_publish_timestamp(changes):
    history = (assertion(), assertion(fact(**changes), evidence(raw_sha256="b" * 64)))
    with pytest.raises(ValueError, match="conflicting same-day"):
        resolve_epss(history)
    # Even older conflicts are not silently erased by selecting a new day.
    with pytest.raises(ValueError, match="conflicting same-day"):
        resolve_epss(history + (assertion(fact(score_date=date(2026, 1, 2))),))


def test_duplicate_fact_different_evidence_is_not_a_conflict():
    rows = (assertion(), assertion(proof=evidence(raw_sha256="b" * 64)))
    assert resolve_epss(rows) == rows[0]
    assert rows[1].evidence.raw_sha256 == "b" * 64


def test_unrelated_identity_source_and_unbounded_history_refused():
    with pytest.raises(ValueError, match="CVE identities"):
        resolve_epss((assertion(), assertion(fact(cve_id="CVE-2026-67890"))))
    with pytest.raises(ValueError, match="source histories"):
        resolve_epss((assertion(), assertion(proof=evidence(source_id="other"))))
    for rows in ((), (assertion(),) * 101):
        with pytest.raises(ValueError, match="bounded"):
            resolve_epss(rows)


@pytest.mark.parametrize(
    "change",
    [
        {"score": True},
        {"score": 2},
        {"percentile": float("nan")},
        {"model_version": " "},
        {"score_timestamp": datetime(2026, 1, 2, tzinfo=UTC)},
    ],
)
def test_unchecked_fact_revalidated_in_selection_resolution_and_delivery(change):
    error = TypeError if isinstance(change.get("score"), bool) else ValueError
    invalid = fact().model_copy(update=change)
    copied = assertion().model_copy(update={"fact": invalid})
    with pytest.raises(error):
        resolve_epss((copied, assertion(fact(score_date=date(2026, 1, 2)))))
    with pytest.raises(error):
        cve(invalid, evidence())
    result = cve(fact(), evidence()).model_copy(update={"epss": invalid})
    batch = DeliveryBatch(
        source=SourceFact(
            id="synthetic_epss",
            name="Test",
            kind="api",
            category="cve",
            base_url="https://fixture.invalid",
        ),
        cves=(result,),
    )
    with pytest.raises(error):
        prepare_delivery(batch)


def test_unchecked_evidence_and_missing_evidence_refused():
    invalid = evidence().model_copy(update={"locator": "https://user:secret@fixture.invalid"})
    with pytest.raises(ValueError):
        cve(fact(), invalid)
    with pytest.raises(ValueError):
        resolve_epss((assertion().model_copy(update={"evidence": invalid}),))
    with pytest.raises(ValueError):
        cve(fact())
    with pytest.raises(ValueError):
        cve(None, evidence())


@pytest.mark.parametrize("compressed", [False, True])
def test_actual_csv_scope_missing_not_zero_and_invalid_nonlocal_row_refused(compressed):
    raw = b"#model_version:synthetic-v1,score_date:2026-01-01\ncve,epss,percentile\nCVE-2026-12345,0,0.8\n"
    encode = gzip.compress if compressed else lambda value: value
    result = parse_epss(encode(raw), include_ids=frozenset({IDENTITY}))
    assert result[0].score == 0 and result[0].percentile == 0.8
    assert parse_epss(encode(raw), include_ids=frozenset({"CVE-2026-67890"})) == ()
    with pytest.raises(ValueError):
        parse_epss(encode(raw + b"CVE-2026-67890,2,0.5\n"), include_ids=frozenset({IDENTITY}))
    with pytest.raises(ValueError):
        parse_epss(encode(raw.replace(b"synthetic-v1", b" ")))
