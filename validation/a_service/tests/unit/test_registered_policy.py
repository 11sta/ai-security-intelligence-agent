"""Policy processing on isolated synthetic bytes; no pending real batch access."""

import hashlib
import json
from datetime import UTC, datetime

import pytest

from pipeline.contracts import Evidence, document_projection
from pipeline.review import audit_receipt, capture_source, process_receipt
from pipeline.sources.http import Capture
from pipeline.sources.policy import CAC_GENAI_URL, parse_policy_html
from pipeline.sources.registry import SOURCES
from pipeline.storage import EvidenceStore
from pipeline.worker import main
from tests.fixtures.policy_capture import policy_html


def evidence():
    return Evidence(
        source_id="cac_genai_2023",
        raw_sha256=hashlib.sha256(policy_html()).hexdigest(),
        captured_at=datetime(2026, 1, 2, tzinfo=UTC),
        parser_version="synthetic-policy-test-v1",
        locator=CAC_GENAI_URL,
    )


def test_policy_capture_audit_offline_cli_and_c_projection_are_separate_from_approval(
    tmp_path, monkeypatch, capsys
):
    store = EvidenceStore(tmp_path)
    content = policy_html()
    calls = []

    def fake(endpoint, *, live):
        assert live and endpoint is SOURCES["cac_genai_2023"].endpoint
        calls.append(endpoint.url)
        return Capture(content, hashlib.sha256(content).hexdigest(), datetime.now(UTC), "text/html")

    monkeypatch.setattr("pipeline.review.capture", fake)
    receipt, relative, digest = capture_source(
        store, batch="synthetic-policy", source_id="cac_genai_2023", live=True
    )
    audit = audit_receipt(store, relative=relative, receipt_sha256=digest)
    assert (
        audit["status"] == "PASS_COLLECTION"
        and audit["evidence"]["parser_version"] == "pipeline-cac-html-v1"
    )
    monkeypatch.chdir(tmp_path)
    assert main(["--receipt", relative, "--receipt-sha256", digest]) == 0
    message = json.loads(capsys.readouterr().out)
    assert not message["database_written"]
    output = store.review_root / message["output"]
    result = json.loads(
        store.read_review(message["output"], hashlib.sha256(output.read_bytes()).hexdigest())
    )
    row = result["c_documents"][0]
    assert row["title"] == "合成测试政策标题" and row["lang"] == "zh"
    assert row["doc_type"] == "regulation" and row["meta"]["body_kind"] == "full_text"
    assert row["external_id"] == "c_1690898327029107"
    assert row["meta"]["publisher"] == "来源： Synthetic Publisher"
    assert row["meta"]["publication_declared"] == "2026年01月01日 15:00"
    assert row["published_at"] is None and row["meta"]["source_modified_at"] is None
    assert (
        row["meta"]["publication_timezone"] is None
        and row["meta"]["current_legal_status"] == "not verified"
    )
    assert "v1" in row["body_text"] and "    synthetic_code()" in row["body_text"]
    assert all(
        value not in row["body_text"]
        for value in ("Unrelated", "synthetic_unsafe", "127.0.0.1", "secret")
    )
    assert row["ai_security_category"] == "unknown" and row["meta"]["needs_review"]
    assert row["meta"]["evidence"]["raw_sha256"] == receipt.raw_sha256
    assert row["cve_ids"] == ["CVE-2026-12345"] and result["c_cves"] == []
    assert result["human_approval"] is None and result["committed_cursor"] is None
    assert not result["database_written"] and not result["index_triggered"]
    with pytest.raises(FileExistsError):
        capture_source(store, batch="synthetic-policy", source_id="cac_genai_2023", live=True)
    assert calls == [CAC_GENAI_URL]


def test_policy_body_edit_preserves_identity_without_inventing_updated_time_or_effectivity():
    a, b = [
        parse_policy_html(policy_html(version=version), evidence=evidence())[0]
        for version in (1, 2)
    ]
    first, second = document_projection(a), document_projection(b)
    assert first["id"] == second["id"] and first["content_hash"] != second["content_hash"]
    assert a.published_at is b.published_at is a.modified_at is b.modified_at is None
    assert a.author is None and a.summary is None
    assert "absence is not withdrawal" in a.metadata["withdrawal_status"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("source_id", "other"),
        ("locator", "https://evil.invalid/a"),
        ("locator", CAC_GENAI_URL + "?page=2"),
    ],
)
def test_policy_origin_is_exact_registered_publication(field, value):
    with pytest.raises(ValueError, match="identity"):
        parse_policy_html(policy_html(), evidence=evidence().model_copy(update={field: value}))


@pytest.mark.parametrize(
    "old,new",
    [
        (b"id=BodyLabel", b"id=other"),
        (b"id=BodyLabel", b"id=BodyLabel hidden"),
        (b"id=BodyLabel", b"id=BodyLabel id=other"),
        (b'<h1 class="title">', b'<h1 class="other">'),
        ("合成测试政策标题".encode(), b" "),
        (b"</h1>", b"</h1><h1 class=title>Ambiguous title</h1>"),
        (
            b'</span>\n      <span id="source">',
            b'</span><span id="pubtime">Other date</span><span id="source">',
        ),
        ("01月01日".encode(), "13月01日".encode()),
        (b"</DIV>", b""),
        (b'class="main-content"', b'class="other"'),
        (b'<div class="zwfenye"></div>', b""),
        (
            b'<div class="zwfenye"></div>',
            b'<div class="zwfenye"><a href="http://127.0.0.1/">next</a></div>',
        ),
        (b'<div class="zwfenye"></div>', b'<div class="zwfenye">Next page</div>'),
        (b'<div class="zwfenye"></div>', b'<a class="zwfenye" href="http://127.0.0.1/"></a>'),
        (b"</head>", b'<link rel="next" href="http://127.0.0.1/"/></head>'),
    ],
)
def test_policy_ambiguous_hidden_truncated_or_paginated_content_fails_closed(old, new):
    with pytest.raises(ValueError):
        parse_policy_html(policy_html().replace(old, new), evidence=evidence())


@pytest.mark.parametrize("kind", ["type", "charset", "link", "partial", "deep", "oversize", "nul"])
def test_policy_receipt_faults_preserve_raw_without_output_or_cursor(tmp_path, monkeypatch, kind):
    content = policy_html()
    if kind == "deep":
        content = content.replace(b"</DIV>", b"<div>" * 65 + b"</div>" * 65 + b"</DIV>")
    if kind == "oversize":
        content += b" " * 3_000_000
    if kind == "nul":
        content = content.replace(b"Synthetic Publisher", b"Synthetic\x00Publisher")
    monkeypatch.setattr(
        "pipeline.review.capture",
        lambda *a, **k: Capture(
            content,
            hashlib.sha256(content).hexdigest(),
            datetime.now(UTC),
            "application/json" if kind == "type" else "text/html",
            charset="gbk" if kind == "charset" else "utf-8",
            link="unknown pagination" if kind == "link" else "",
            complete=kind != "partial",
        ),
    )
    store = EvidenceStore(tmp_path)
    receipt, relative, digest = capture_source(
        store, batch="synthetic-policy-fault", source_id="cac_genai_2023", live=True
    )
    result, _ = process_receipt(store, relative=relative, receipt_sha256=digest)
    assert result["status"] == "PAUSED_REVIEW" and not result["database_written"]
    assert result["committed_cursor"] is None
    assert store.read_raw(receipt.raw_relative, receipt.raw_sha256) == content
    assert not list(store.review_root.glob("results/*.processed.json"))


def test_policy_missing_language_or_publication_is_not_english_or_fabricated_datetime():
    content = (
        policy_html()
        .replace(b' lang="zh"', b"")
        .replace(b'<span id="pubtime">2026', b'<span id="ignored">2026')
    )
    item = parse_policy_html(content, evidence=evidence())[0]
    assert item.lang == "und" and item.published_at is None
    assert item.metadata["publication_declared"] is None
