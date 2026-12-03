from __future__ import annotations

import json

import pytest

from pipeline.enrich.cpe import validate_cpe, validate_cpes
from pipeline.enrich.cve import CveFact, cve_projection, parse_nvd

VALID = "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"


def test_valid_cpe_is_preserved_and_escaped_colon_is_supported() -> None:
    escaped = "cpe:2.3:a:acme:widget\\:pro:*:*:*:*:*:*:*:*"
    assert validate_cpe(VALID) == VALID
    assert validate_cpe(escaped) == escaped
    validate_cpes((VALID, escaped))


@pytest.mark.parametrize(
    "value",
    [
        None,
        "cpe:2.2:a:acme:widget:*:*:*:*:*:*:*:*",
        "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*",
        "cpe:2.3:a:acme:widget::up:*:*:*:*:*:*",
        "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:ba?d",
        "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:\\",
    ],
)
def test_invalid_cpe_is_rejected(value: object) -> None:
    with pytest.raises((TypeError, ValueError)):
        validate_cpe(value)


def test_nvd_parser_validates_cpe_and_keeps_match_condition() -> None:
    payload = {
        "cve": {
            "id": "CVE-2026-1234",
            "published": "2026-01-01T00:00:00",
            "lastModified": "2026-01-01T00:00:00",
            "configurations": [
                {"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": VALID}]}]}
            ],
            "weaknesses": [],
            "metrics": {},
        }
    }
    fact = parse_nvd(json.dumps(payload).encode())
    assert fact.cpe_matches == (VALID,)
    assert cve_projection(fact)["cpe_matches"] == [VALID]


def test_projection_rechecks_copied_cpe() -> None:
    fact = CveFact(cve_id="CVE-2026-1234", authority="NVD")
    copied = fact.model_copy(update={"cpe_matches": ("not-a-cpe",)})
    with pytest.raises(ValueError):
        cve_projection(copied)


@pytest.mark.parametrize("product", [r"widget\\pro", r"widget\?pro", "?widget?", "*widget*", "-"])
def test_legal_escape_pairs_and_edge_wildcards(product: str) -> None:
    value = VALID.replace("widget", product)
    assert validate_cpe(value) == value


@pytest.mark.parametrize(
    "value",
    [
        VALID.replace(":a:", ":x:"),
        VALID.replace("widget", "产品"),
        VALID.replace("widget", "wid get"),
        VALID.replace("widget", "wid# get"),
        VALID.replace("widget", "wid*get"),
        VALID.replace("widget", "wid?get"),
        VALID.replace("widget", r"widget\q"),
        VALID.replace("widget", "w" * 2048),
        VALID + "\n",
        True,
    ],
)
def test_part_ascii_length_controls_and_internal_wildcards(value: object) -> None:
    with pytest.raises((TypeError, ValueError)):
        validate_cpe(value)


def test_language_attribute_and_budget() -> None:
    fields = VALID.split(":")
    fields[8] = "en-US"
    assert validate_cpe(":".join(fields)) == ":".join(fields)
    fields[8] = "english"
    with pytest.raises(ValueError):
        validate_cpe(":".join(fields))
    with pytest.raises(ValueError):
        validate_cpes((VALID,) * 1001)


def test_resolver_rechecks_invalid_older_copied_candidate() -> None:
    from datetime import UTC, datetime

    from pipeline.contracts import Evidence
    from pipeline.enrich.resolver import FactAssertion, resolve_cve

    evidence = Evidence(
        source_id="nvd",
        raw_sha256="a" * 64,
        captured_at=datetime(2026, 1, 1, tzinfo=UTC),
        parser_version="synthetic-v1",
        locator="https://nvd.nist.gov/",
    )
    fact = CveFact(
        cve_id="CVE-2026-1234",
        authority="NVD",
        modified_at=datetime(2026, 1, 2, tzinfo=UTC),
        cpe_matches=(VALID,),
    )
    current = FactAssertion(fact=fact, evidence=evidence)
    older = current.model_copy(
        update={
            "fact": fact.model_copy(
                update={"modified_at": datetime(2026, 1, 1, tzinfo=UTC), "cpe_matches": ("bad",)}
            )
        }
    )
    with pytest.raises(ValueError):
        resolve_cve((current, older))
