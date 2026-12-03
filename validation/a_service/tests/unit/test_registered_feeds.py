"""Registered-feed regressions, synthetic temporary bytes only; no real sources."""

import hashlib
import json
from datetime import UTC, datetime

import pytest

from pipeline.contracts import Evidence, document_projection
from pipeline.review import audit_receipt, capture_source, process_receipt
from pipeline.sources.feed import parse_feed
from pipeline.sources.http import Capture, validate_endpoint
from pipeline.sources.registry import SOURCES
from pipeline.storage import EvidenceStore
from pipeline.worker import main
from tests.fixtures.feed_capture import rss


def evidence(source_id="hf_community"):
    return Evidence(
        source_id=source_id,
        raw_sha256="a" * 64,
        captured_at=datetime(2026, 1, 2, tzinfo=UTC),
        parser_version="synthetic-feed-test-v1",
        locator=SOURCES[source_id].endpoint.url,
    )


def parse(content, source_id="hf_community"):
    definition = SOURCES[source_id]
    return parse_feed(
        content,
        evidence=evidence(source_id),
        doc_type=definition.feed_policy.doc_type,
        policy=definition.feed_policy,
    )


@pytest.mark.parametrize("source_id", ["hf_community", "hf_blog"])
def test_feed_capture_audit_projection_and_no_ingestion(tmp_path, monkeypatch, source_id):
    store = EvidenceStore(tmp_path)
    content = rss(source_id)
    calls = []

    def fake(endpoint, *, live):
        assert live and endpoint is SOURCES[source_id].endpoint
        calls.append(endpoint.url)
        return Capture(
            content, hashlib.sha256(content).hexdigest(), datetime.now(UTC), "application/rss+xml"
        )

    monkeypatch.setattr("pipeline.review.capture", fake)
    receipt, relative, digest = capture_source(
        store, batch="synthetic-feed", source_id=source_id, live=True
    )
    assert receipt.state == "CAPTURED_UNAUDITED"
    audit = audit_receipt(store, relative=relative, receipt_sha256=digest)
    assert audit["status"] == "PASS_COLLECTION"
    result, destination = process_receipt(store, relative=relative, receipt_sha256=digest)
    projection = result["c_documents"][0]
    assert projection["doc_type"] == SOURCES[source_id].feed_policy.doc_type
    assert projection["ai_security_category"] == "unknown"
    assert projection["author"] == "Synthetic Author"
    assert projection["lang"] == "und" and projection["meta"]["language_basis"] == "unknown"
    assert projection["meta"]["body_kind"] == "excerpt"
    assert "not proven complete history" in projection["meta"]["feed_scope"]
    assert projection["meta"]["evidence"]["raw_sha256"] == receipt.raw_sha256
    assert "synthetic_unsafe" not in projection["body_text"]
    assert "    synthetic_code()" in projection["body_text"]
    assert projection["cve_ids"] == ["CVE-2026-12345"]
    assert result["c_cves"] == [] and result["human_approval"] is None
    assert not result["database_written"] and not result["index_triggered"]
    assert result["committed_cursor"] is None
    assert json.loads((store.review_root / destination).read_bytes()) == result
    with pytest.raises(FileExistsError):
        capture_source(store, batch="synthetic-feed", source_id=source_id, live=True)
    assert len(calls) == 1  # No item links, retries or implicit pagination fetched.


@pytest.mark.parametrize("source_id", ["hf_community", "hf_blog"])
def test_feed_edit_same_identity_changes_body_not_invented_dates(source_id):
    first = parse(rss(source_id), source_id)[0]
    second = parse(rss(source_id, version=2), source_id)[0]
    a, b = document_projection(first), document_projection(second)
    assert a["id"] == b["id"] and a["content_hash"] != b["content_hash"]
    assert first.published_at == second.published_at == datetime(2026, 1, 1, tzinfo=UTC)
    assert first.modified_at is None and second.modified_at is None
    assert "absence is not withdrawal" in second.metadata["withdrawal_status"]


@pytest.mark.parametrize(
    "old,new",
    [
        (b"discuss.huggingface.co/t/", b"evil.invalid/t/"),
        (b"discuss.huggingface.co/t/", b"discuss.huggingface.co/account/"),
        (b"discuss.huggingface.co/t/", b"discuss.huggingface.co/t/../account/"),
        (b"discuss.huggingface.co/t/", b"discuss.huggingface.co/t/%2e%2e/account/"),
        (b"<link>https://discuss.huggingface.co/latest", b"<link>https://evil.invalid/latest"),
        (b'href="https://discuss.huggingface.co/latest.rss"', b'href="https://evil.invalid/feed"'),
        (b'<rss version="2.0"', b'<rss version="1.0"'),
        (b"</channel>", b"</channel><channel/>"),
        (b"</guid>", b"</guid><guid>ambiguous</guid>"),
        (b"00:00:00 GMT", b"00:00:00"),
        (b"</channel>", b'<atom:link rel="next" href="http://127.0.0.1"/></channel>'),
    ],
)
def test_bad_feed_identity_structure_dates_or_pagination_are_refused(old, new):
    with pytest.raises(ValueError):
        parse(rss("hf_community").replace(old, new))


def test_empty_feed_and_missing_item_date_do_not_invent_facts():
    assert parse(rss("hf_community", empty=True)) == ()
    no_day = rss("hf_community").replace(b"<pubDate>Thu, 01 Jan 2026 00:00:00 GMT</pubDate>", b"")
    assert parse(no_day)[0].published_at is None


@pytest.mark.parametrize("case", ["html", "pagination", "xxe", "duplicate", "oversize"])
def test_feed_receipt_failure_preserves_raw_no_processed_or_cursor(tmp_path, monkeypatch, case):
    content = rss("hf_community")
    if case == "xxe":
        content = b'<!DOCTYPE rss [<!ENTITY x SYSTEM "file:///secret">]>' + content
    if case == "duplicate":
        item = content[content.index(b"<item>") : content.index(b"</item>") + 7]
        content = content.replace(b"</channel>", item + b"</channel>")
    if case == "oversize":
        content += b" " * 2_000_000
    monkeypatch.setattr(
        "pipeline.review.capture",
        lambda *a, **k: Capture(
            content,
            hashlib.sha256(content).hexdigest(),
            datetime.now(UTC),
            "text/html" if case == "html" else "application/rss+xml",
            link="unrecognized pagination" if case == "pagination" else "",
        ),
    )
    store = EvidenceStore(tmp_path)
    receipt, relative, digest = capture_source(
        store, batch="synthetic-fault", source_id="hf_community", live=True
    )
    result, _ = process_receipt(store, relative=relative, receipt_sha256=digest)
    assert result["status"] == "PAUSED_REVIEW" and not result["database_written"]
    assert result["committed_cursor"] is None
    assert store.read_raw(receipt.raw_relative, receipt.raw_sha256) == content
    assert not list(store.review_root.glob("results/*.processed.json"))


def test_registered_feeds_cli_is_offline_and_network_remains_opt_in(tmp_path, monkeypatch, capsys):
    store = EvidenceStore(tmp_path)
    content = rss("hf_blog")
    monkeypatch.setattr(
        "pipeline.review.capture",
        lambda *a, **k: Capture(
            content, hashlib.sha256(content).hexdigest(), datetime.now(UTC), "application/rss+xml"
        ),
    )
    with pytest.raises(PermissionError):
        capture_source(store, batch="no-network", source_id="hf_blog")
    _, relative, digest = capture_source(
        store, batch="synthetic-cli", source_id="hf_blog", live=True
    )
    monkeypatch.chdir(tmp_path)
    assert main(["--receipt", relative, "--receipt-sha256", digest]) == 0
    assert not json.loads(capsys.readouterr().out)["database_written"]
    for source_id in ("hf_community", "hf_blog"):
        validate_endpoint(SOURCES[source_id].endpoint)


@pytest.mark.parametrize("kind", ["text", "html", "xhtml"])
def test_atom_body_types_preserve_literal_text_or_html_blocks(kind):
    body = {
        "text": "&lt;script&gt;literal code&lt;/script&gt;",
        "html": "&lt;p&gt;Synthetic paragraph&lt;/p&gt;",
        "xhtml": '<div xmlns="http://www.w3.org/1999/xhtml"><p>First</p><p>Second</p></div>',
    }[kind]
    content = f'''<feed xmlns="http://www.w3.org/2005/Atom"><entry>
      <id>synthetic-atom</id><title>Synthetic</title><link href="https://huggingface.co/blog/synthetic"/>
      <content type="{kind}">{body}</content><author><name>Synthetic Author</name></author>
      <published>2026-01-01T00:00:00Z</published><updated>2026-01-02T00:00:00Z</updated>
      </entry></feed>'''.encode()
    doc = parse(content, "hf_blog")[0]
    assert doc.author == "Synthetic Author"
    expected = {
        "text": "<script>literal code</script>",
        "html": "Synthetic paragraph",
        "xhtml": "First\n\nSecond",
    }
    assert doc.body_text == expected[kind]


def test_atom_remote_content_is_not_fetched_or_replaced_by_summary():
    content = b"""<feed xmlns="http://www.w3.org/2005/Atom"><entry><id>x</id><title>x</title>
      <link href="https://huggingface.co/blog/x"/><content src="http://127.0.0.1/"/>
      <summary>Fallback must not conceal remote content</summary></entry></feed>"""
    with pytest.raises(ValueError, match="external Atom content"):
        parse(content, "hf_blog")


@pytest.mark.parametrize(
    "declared,expected",
    [("zh-CN", "zh-CN"), ("en", "en"), ("zh-Hant-TW", "und"), ("invalid value", "und")],
)
def test_rss_language_preserves_declaration_without_default_or_truncation(declared, expected):
    content = rss("hf_blog").replace(
        b"</channel>", f"<language>{declared}</language></channel>".encode()
    )
    doc = parse(content, "hf_blog")[0]
    assert doc.lang == expected and doc.metadata["publisher_language"] == declared
    assert document_projection(doc)["lang"] == expected


def atom_item(*, links="", content_attributes="", root_attributes="", entry_attributes=""):
    return f"""<feed xmlns="http://www.w3.org/2005/Atom" {root_attributes}>
      <link rel="self" href="https://huggingface.co/blog/feed.xml"/>
      <entry {entry_attributes}><id>synthetic-link</id><title>Synthetic</title>
      {links}<content {content_attributes}>Synthetic body</content></entry></feed>""".encode()


@pytest.mark.parametrize(
    "root,entry,body,expected",
    [
        ("en", None, None, "en"),
        ("en", "fr", None, "fr"),
        ("en", "fr", "zh-CN", "zh-CN"),
        ("en", None, "", "und"),
    ],
)
def test_atom_body_language_inherits_and_explicit_empty_resets(root, entry, body, expected):
    doc = parse(
        atom_item(
            links='<link href="https://huggingface.co/blog/synthetic"/>',
            root_attributes=f'xml:lang="{root}"',
            entry_attributes=f'xml:lang="{entry}"' if entry is not None else "",
            content_attributes=f'xml:lang="{body}"' if body is not None else "",
        ),
        "hf_blog",
    )[0]
    assert doc.lang == expected


def test_atom_document_link_is_html_not_first_pdf_and_entry_self_is_not_feed_self():
    doc = parse(
        atom_item(
            links="""<link type="application/pdf" href="https://evil.invalid/unfetched.pdf"/>
          <link type="text/html" href="https://huggingface.co/blog/synthetic"/>
          <link rel="self" href="https://huggingface.co/blog/synthetic.atom"/>"""
        ),
        "hf_blog",
    )[0]
    assert doc.url == "https://huggingface.co/blog/synthetic" and doc.lang == "und"


@pytest.mark.parametrize(
    "extra",
    [
        '<link href="https://huggingface.co/blog/other"/>',
        '<link href="https://evil.invalid/unreviewed"/>',
    ],
)
def test_ambiguous_atom_html_representations_are_not_selected_by_order(extra):
    with pytest.raises(ValueError, match="representation"):
        parse(
            atom_item(links='<link href="https://huggingface.co/blog/synthetic"/>' + extra),
            "hf_blog",
        )


@pytest.mark.parametrize(
    "kind", ["duplicate_total", "empty_total", "deep", "wide", "encoded_control"]
)
def test_feed_structure_or_decoded_reference_faults_are_rejected(kind):
    content = rss("hf_blog")
    if kind in {"duplicate_total", "empty_total"}:
        field = (
            '<op:totalResults xmlns:op="http://a9.com/-/spec/opensearch/1.1/">1</op:totalResults>'
        )
        fields = field * 2 if kind == "duplicate_total" else field.replace(">1<", "><")
        content = content.replace(b"</rss>", fields.encode() + b"</rss>")
    if kind == "deep":
        content = content.replace(b"</channel>", b"<x>" * 65 + b"</x>" * 65 + b"</channel>")
    if kind == "wide":
        content = content.replace(b"</channel>", b"<x/>" * 20_001 + b"</channel>")
    if kind == "encoded_control":
        content = content.replace(b"/blog/synthetic", b"/blog/%00synthetic")
    with pytest.raises(ValueError):
        parse(content, "hf_blog")
