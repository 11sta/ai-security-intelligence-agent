"""Synthetic isolated tests of the portable package; no live capture or real DB."""

import ast
import gzip
import hashlib
import json
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from pipeline.aisec import classify_products
from pipeline.contracts import Classification, DocumentFact, Evidence, document_projection
from pipeline.enrich.cve import (
    CveFact,
    CvssFact,
    cve_projection,
    kev_membership,
    parse_cna,
    parse_nvd,
    severity,
)
from pipeline.enrich.epss import parse_epss
from pipeline.processing import extract_cves, html_body, normalize_text
from pipeline.sources.advisory import parse_advisories
from pipeline.sources.feed import parse_feed
from pipeline.sources.http import Endpoint, capture, validate_endpoint
from pipeline.worker import main, process_file
from validation_paths import pipeline_root


def evidence():
    return Evidence(
        source_id="synthetic_source",
        raw_sha256="a" * 64,
        captured_at=datetime(2026, 10, 9, tzinfo=UTC),
        parser_version="synthetic-v1",
        locator="/fixture/record",
    )


def document(**updates):
    values = {
        "external_id": "synthetic-1",
        "doc_type": "paper",
        "title": "Synthetic paper",
        "body_text": "Synthetic paragraph\r\n\r\n    code()  ",
        "body_kind": "abstract",
        "url": "https://arxiv.org/abs/2601.12345",
        "evidence": evidence(),
        "synthetic": True,
    }
    values.update(updates)
    return DocumentFact(**values)


def cna():
    return {
        "dataVersion": "5.1",
        "cveMetadata": {
            "cveId": "CVE-2026-12345",
            "state": "PUBLISHED",
            "datePublished": "2026-01-01T00:00:00Z",
        },
        "containers": {
            "cna": {
                "title": "Synthetic vulnerability",
                "descriptions": [{"lang": "en", "value": "Synthetic description"}],
                "affected": [
                    {
                        "vendor": "Example",
                        "product": "Synthetic",
                        "versions": [
                            {
                                "version": "1",
                                "lessThan": "2",
                                "versionType": "custom",
                                "status": "affected",
                            },
                            {
                                "version": "3",
                                "lessThanOrEqual": "4",
                                "versionType": "custom",
                                "status": "affected",
                            },
                            {"version": "5", "status": "unaffected"},
                        ],
                    }
                ],
            }
        },
    }


def test_projection_normalizes_body_preserves_provenance_and_c_ownership():
    item = document(metadata={"synthetic": False, "ai_reason": "forged"}, vendors=("EXAMPLE",))
    result = document_projection(item)
    assert result["body_text"] == "Synthetic paragraph\n\n    code()"
    assert result["content_hash"] == hashlib.sha256(result["body_text"].encode()).hexdigest()
    assert result["vendors"] == ["example"]
    assert result["meta"]["synthetic"] is True
    assert result["meta"]["ai_reason"] == "not classified"
    assert result["meta"]["body_kind"] == "abstract"
    assert (
        not {"index_status", "chunk_count", "indexed_at", "index_error", "revision"} & result.keys()
    )
    changed = document(body_text="Updated synthetic text")
    assert document_projection(changed)["id"] == result["id"]
    assert document_projection(changed)["content_hash"] != result["content_hash"]


@pytest.mark.parametrize(
    "url",
    [
        "file:///secret",
        "https://user:secret@example.com/a",
        "https://example.com:123/a",
        "https://example.com/\nfoo",
    ],
)
def test_document_rejects_unsafe_reference_syntax(url):
    with pytest.raises(ValueError):
        document(url=url)


@pytest.mark.parametrize(
    "updates",
    [
        {"body_text": " "},
        {"title": "\x00"},
        {"lang": "a" * 9},
        {"cve_ids": ("bad",)},
        {"published_at": datetime(2026, 1, 1, tzinfo=UTC).replace(tzinfo=None)},
        {
            "published_at": datetime(2026, 2, 1, tzinfo=UTC),
            "modified_at": datetime(2026, 1, 1, tzinfo=UTC),
        },
    ],
)
def test_invalid_facts_are_rejected(updates):
    with pytest.raises(ValueError):
        document(**updates)


def test_classification_does_not_invent_probability_or_human_labels():
    result = classify_products(("EXACT",), {"exact": "infra"})
    assert result.category == "infra" and result.confidence is None
    assert result.method == "deterministic"
    assert classify_products(("alias",), {"exact": "infra"}).category == "unknown"
    assert classify_products(("x", "y"), {"x": "infra", "y": "supply_chain"}).needs_review
    with pytest.raises(ValidationError):
        Classification(category="unknown", needs_review=False)
    with pytest.raises(ValidationError):
        Classification(category="infra", method="model_candidate", needs_review=False)


def test_html_requires_content_boundary_and_preserves_code():
    html = b"<nav>noise</nav><main><h1>Title</h1><script>secret()</script><p>Body</p><pre>  x\n    y</pre><footer>noise</footer></main>"
    body = html_body(html)
    assert "secret" not in body and "noise" not in body
    assert "    y" in body and "Title" in body and "Body" in body
    with pytest.raises(ValueError):
        html_body(b"<body><div>Navigation only</div></body>")
    assert html_body(b'<div id="content">Article</div>', selector_id="content") == "Article"


def test_normalization_and_cve_extraction_are_stable():
    assert normalize_text("e\u0301\r\n\r\n\r\nx") == "é\n\nx"
    assert extract_cves("cve-2026-12345 CVE-2026-12345 CVE-2026-1") == ("CVE-2026-12345",)
    with pytest.raises(ValueError):
        normalize_text("\x00")


@pytest.mark.parametrize(
    "score,expected",
    [
        (None, "unknown"),
        (0, "none"),
        (3.9, "low"),
        (4, "medium"),
        (7, "high"),
        (9, "critical"),
        (10, "critical"),
    ],
)
def test_severity_boundaries(score, expected):
    assert severity(score) == expected


@pytest.mark.parametrize(
    "score,error",
    [
        (True, TypeError),
        (-1, ValueError),
        (11, ValueError),
        (float("nan"), ValueError),
        (float("inf"), ValueError),
    ],
)
def test_metric_rejects_invalid_scores(score, error):
    with pytest.raises(error):
        CvssFact(
            score=score,
            vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            version="3.1",
            source="fixture",
        )


def test_cna_keeps_all_version_entries_without_guessing_fixed_releases():
    item = parse_cna(json.dumps(cna()).encode())
    assert len(item.version_facts) == 3 and len(item.affected_versions) == 2
    assert item.fixed_versions == ()
    result = cve_projection(item)
    assert result["vendors"] == ["example"]
    assert "kev_listed" not in result and "fixed_versions" not in result
    assert "cvss" not in result["enrichment_steps"]


def test_cna_rejected_and_unsupported_records_do_not_become_current_facts():
    payload = cna()
    payload["cveMetadata"]["state"] = "REJECTED"
    with pytest.raises(ValueError):
        parse_cna(json.dumps(payload).encode())


def test_nvd_contributes_facts_not_identity_or_unknown_defaults():
    raw = {
        "cve": {
            "id": "CVE-2026-12345",
            "published": "2026-01-01T00:00:00",
            "descriptions": [{"lang": "en", "value": "Must not overwrite CNA"}],
        }
    }
    result = cve_projection(parse_nvd(json.dumps(raw).encode()))
    assert result["published_at"].tzinfo is not None
    assert not {"title", "description", "kev_listed", "cvss_score"} & result.keys()


def test_conflicting_cvss_is_not_resolved_by_arbitrary_score_or_source_sort():
    metrics = tuple(
        CvssFact(score=score, vector=vector, version="3.1", source=source)
        for score, vector, source in (
            (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "a"),
            (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "b"),
        )
    )
    with pytest.raises(ValueError):
        cve_projection(CveFact(cve_id="CVE-2026-12345", authority="NVD", metrics=metrics))


def test_kev_absence_is_only_validated_catalog_membership():
    payload = {
        "catalogVersion": "synthetic-1",
        "count": 1,
        "vulnerabilities": [{"cveID": "CVE-2026-12345"}],
    }
    assert kev_membership(json.dumps(payload).encode(), "CVE-2026-12345") is True
    assert kev_membership(json.dumps(payload).encode(), "CVE-2026-99999") is False
    payload["count"] = 2
    with pytest.raises(ValueError):
        kev_membership(json.dumps(payload).encode(), "CVE-2026-99999")


@pytest.mark.parametrize("day", ["2026-10-09", "2026-10-09T00:00:00+0000", "2026-10-09T12:00:00Z"])
def test_epss_date_model_probability_and_gzip(day):
    content = f"#model_version:synthetic,score_date:{day}\ncve,epss,percentile\nCVE-2026-12345,0,0.9\n".encode()
    plain = parse_epss(content)
    assert parse_epss(gzip.compress(content)) == plain
    assert plain[0].score == 0 and plain[0].model_version == "synthetic"
    assert plain[0].score_date.isoformat() == "2026-10-09"


@pytest.mark.parametrize(
    "row",
    [
        "CVE-2026-12345,nan,0.1",
        "CVE-2026-12345,1.1,0.2",
        "bad,0.1,0.2",
        "CVE-2026-12345,0.1",
        "CVE-2026-12345,0.1,0.2,extra",
    ],
)
def test_epss_malformed_rows_fail_instead_of_partially_succeeding(row):
    content = (
        f"#model_version:synthetic,score_date:2026-10-09\ncve,epss,percentile\n{row}\n".encode()
    )
    with pytest.raises(ValueError):
        parse_epss(content)


def test_rss_excerpt_no_published_date_is_not_fabricated():
    content = b"<rss><channel><item><guid>fixture-1</guid><link>https://example.com/a</link><title>Synthetic</title><description>&lt;p&gt;CVE-2026-12345&lt;/p&gt;</description></item></channel></rss>"
    result = parse_feed(content, evidence=evidence(), doc_type="blog")
    assert result[0].body_kind == "excerpt" and result[0].published_at is None
    assert result[0].cve_ids == ("CVE-2026-12345",)
    with pytest.raises(ValueError):
        duplicate = content[content.index(b"<item>") : content.index(b"</item>") + 7]
        parse_feed(
            content.replace(b"</channel>", duplicate + b"</channel>"),
            evidence=evidence(),
            doc_type="blog",
        )


def test_xml_external_entities_and_paginated_atom_are_rejected():
    from defusedxml.common import DefusedXmlException

    with pytest.raises(DefusedXmlException):
        parse_feed(
            b'<!DOCTYPE rss [<!ENTITY x SYSTEM "file:///secret">]><rss/>',
            evidence=evidence(),
            doc_type="community",
        )
    with pytest.raises(ValueError):
        parse_feed(
            b'<feed xmlns="http://www.w3.org/2005/Atom"><link rel="next" href="https://evil.invalid"/></feed>',
            evidence=evidence(),
            doc_type="paper",
        )


def test_advisory_origin_state_cve_and_complete_enumeration():
    row = {
        "ghsa_id": "GHSA-2345-6789-cfgh",
        "state": "published",
        "html_url": "https://github.com/ollama/ollama/security/advisories/GHSA-2345-6789-cfgh",
        "summary": "Synthetic",
        "description": "Synthetic advisory body",
        "cve_id": None,
        "published_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-02-01T00:00:00Z",
    }
    raw = json.dumps([row]).encode()
    assert parse_advisories(raw, repository="ollama/ollama", evidence=evidence())[0].cve_ids == ()
    with pytest.raises(ValueError):
        parse_advisories(raw, repository="ollama/ollama", evidence=evidence(), has_next_page=True)
    row["html_url"] = "https://example.com/fake"
    with pytest.raises(ValueError):
        parse_advisories(
            json.dumps([row]).encode(), repository="ollama/ollama", evidence=evidence()
        )


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com",
        "https://127.0.0.1/a",
        "https://[::1]/a",
        "https://user:secret@example.com",
        "https://example.com:444/a",
        "https://evil.invalid/a",
    ],
)
def test_endpoint_validation_and_explicit_network_opt_in(url):
    with pytest.raises(ValueError):
        validate_endpoint(Endpoint(url, frozenset({"example.com", "127.0.0.1", "::1"})))
    with pytest.raises(PermissionError):
        capture(Endpoint("https://example.com", frozenset({"example.com"})))


def test_worker_check_never_initializes_database_or_live_scheduler(capsys):
    assert main(["--check"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["database_written"] is False and result["live_scheduler"] is False
    with pytest.raises(SystemExit):
        main([])


def test_worker_rejects_nonraw_input_before_reading(tmp_path):
    with pytest.raises(ValueError):
        process_file(tmp_path / "secret", expected_hash="a" * 64, format_name="cna")


def test_portable_package_has_no_eager_legacy_app_or_c_runtime_dependency():
    paths = list(pipeline_root().rglob("*.py"))
    assert paths, "the integrated pipeline must actually be scanned"
    for path in paths:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        imports = [node.module or "" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)]
        imports += [
            name.name
            for node in ast.walk(tree)
            if isinstance(node, ast.Import)
            for name in node.names
        ]
        assert not any(
            name.split(".")[0] in {"app", "shared", "celery", "qdrant_client"} for name in imports
        )
