import ast
import csv
import io
import json
from email.message import Message
from pathlib import Path
from urllib.error import HTTPError, URLError

import pytest

from app.collectors.errors import ConfigCollectorError
from app.storage.raw_store import RawEvidenceStore
from scripts import collect_review_batch as review
from tests.fixtures.arxiv_fixture import atom_feed


def advisory(**changes):
    return {
        "ghsa_id": "GHSA-2345-cfgh-jmpq",
        "cve_id": None,
        "state": "published",
        "summary": '=HYPERLINK("http://evil.invalid")',
        "description": "Synthetic fixture, not a real security finding",
        "published_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-02T00:00:00Z",
        "html_url": "https://github.com/ollama/ollama/security/advisories/GHSA-2345-cfgh-jmpq",
        **changes,
    }


def fake_opener(monkeypatch, content, *, link="", status=200, media="application/json"):
    headers = Message()
    headers["Content-Type"] = media
    if link:
        headers["Link"] = link
    calls = []

    class Response(io.BytesIO):
        pass

    class Opener:
        def open(self, req, *, timeout):
            calls.append((req.full_url, timeout))
            response = Response(content)
            response.headers, response.status = headers, status
            return response

    monkeypatch.setattr(review.request, "build_opener", lambda *_: Opener())
    return calls


def test_capture_then_review_keeps_original_and_manual_columns_blank(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    content = json.dumps([advisory()]).encode()
    calls = fake_opener(monkeypatch, content, link='<https://evil.invalid>; rel="next"')
    capture = review.capture_source("fixture_batch", "ollama_vendor")
    assert len(calls) == 1 and calls[0][1] == 20
    assert capture["status"] == "CAPTURED_PENDING_HUMAN"
    assert Path(capture["raw"]["uri"]).read_bytes() == content
    result = review.assemble("fixture_batch")
    assert result["items"] == 1 and result["human_approval"] is None
    assert result["database_written"] is False
    folder = Path(result["directory"])
    with (folder / "人工校验清单.csv").open(encoding="utf-8-sig", newline="") as stream:
        row = next(csv.DictReader(stream))
    assert row["人工结论"] == row["人工备注"] == ""
    assert row["标题"].startswith("'=")
    assert "下一页" in row["边界说明"]
    assert advisory()["summary"] in (folder / row["审阅文本"]).read_text(encoding="utf-8")
    with pytest.raises(FileExistsError):
        review.capture_source("fixture_batch", "ollama_vendor")
    assert len(calls) == 1  # reservation prevents implicit retry
    with pytest.raises(ValueError, match="immutable"):
        review.assemble("fixture_batch")


@pytest.mark.parametrize(
    "changes",
    [
        {"html_url": "https://evil.invalid/advisory"},
        {"state": "draft"},
        {"ghsa_id": "../outside"},
        {"cve_id": "made-up"},
        {"summary": ""},
    ],
)
def test_untrusted_advisory_fields_fail_closed(changes):
    with pytest.raises(ValueError):
        review.advisory_items(
            json.dumps([advisory(**changes)]).encode(), review.SOURCES["ollama_vendor"]
        )


def test_duplicate_and_nonlist_responses_not_claimed_complete():
    with pytest.raises(ValueError, match="duplicate"):
        review.advisory_items(
            json.dumps([advisory(), advisory()]).encode(), review.SOURCES["ollama_vendor"]
        )
    with pytest.raises(TypeError):
        review.advisory_items(b'{"message":"error"}', review.SOURCES["ollama_vendor"])


@pytest.mark.parametrize("batch", ["..", "../escape", "C:escape", "a/b", "a\\b"])
def test_batch_path_escape_rejected(tmp_path, monkeypatch, batch):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError):
        review.batch_path(batch)


@pytest.mark.parametrize("value", ["=1+1", "  +123", "\tcmd", "\n=cmd", "@sum(1)", "-1"])
def test_spreadsheet_cells_never_execute_formulas(value):
    assert review._csv_safe(value).startswith("'")


def test_redirect_cannot_fetch_a_second_endpoint():
    with pytest.raises(ConfigCollectorError):
        review._NoRedirect().redirect_request(
            None, None, 302, "fixture", None, "http://127.0.0.1/secret"
        )


def test_failed_request_persists_attempt_and_does_not_retry(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    calls = []

    class Opener:
        def open(self, *args, **kwargs):
            calls.append(1)
            raise URLError("synthetic network failure")

    monkeypatch.setattr(review.request, "build_opener", lambda *_: Opener())
    result = review.capture_source("fixture", "ollama_vendor")
    assert result["status"] == "PAUSED_CAPTURE" and result["raw"] is None
    assert len(calls) == 1
    with pytest.raises(FileExistsError):
        review.capture_source("fixture", "ollama_vendor")
    assert len(calls) == 1


def test_http_error_body_retained_not_exported_as_advisory(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    class Opener:
        def open(self, *args, **kwargs):
            raise HTTPError(
                "https://api.github.com/fixture",
                403,
                "fixture",
                Message(),
                io.BytesIO(b'{"message":"limited"}'),
            )

    monkeypatch.setattr(review.request, "build_opener", lambda *_: Opener())
    result = review.capture_source("fixture", "ollama_vendor")
    assert result["status"] == "PAUSED_CAPTURE" and result["http_status"] == 403
    assert Path(result["raw"]["uri"]).read_bytes() == b'{"message":"limited"}'
    assert review.assemble("fixture")["items"] == 0


def test_pdf_only_original_and_html_preview_not_deep_processing(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    fake_opener(monkeypatch, b"%PDF-1.7 synthetic fixture", media="application/pdf")
    review.capture_source("fixture", "nist_aml_2025")
    fake_opener(
        monkeypatch,
        "<html><head><script>evil()</script></head><body>生成式人工智能服务管理暂行办法</body></html>".encode(),
        media="text/html; charset=utf-8",
    )
    review.capture_source("fixture", "cac_genai_2023")
    result = review.assemble("fixture")
    assert result["items"] == 2
    folder = Path(result["directory"])
    assert (folder / "attachments/nist_aml_2025.pdf").read_bytes().startswith(b"%PDF-")
    text = "".join(p.read_text(encoding="utf-8") for p in (folder / "items").glob("*.txt"))
    assert "evil()" not in text and "未进行PDF解析" in text


def test_reused_paper_raw_hash_checked_and_truth_not_filled(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    raw = RawEvidenceStore().put(
        source_code="arxiv_ai_security",
        native_id="fixture",
        content=atom_feed(),
        content_type="application/atom+xml",
    )
    result = review.assemble("fixture", paper_raw=raw.uri, paper_hash=raw.sha256)
    assert result["items"] == 1 and not result["database_written"]


def test_script_has_no_database_worker_or_import_delivery_entrypoint():
    tree = ast.parse(Path(review.__file__).read_text(encoding="utf-8"))
    imports = [node.module or "" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)]
    assert not any(
        name.startswith(
            ("sqlalchemy", "app.db", "app.models", "shared", "app.ingestion", "app.tasks")
        )
        for name in imports
    )
    with pytest.raises(SystemExit) as error:
        review.main(["--batch", "fixture", "--source", "ollama_vendor"])
    assert error.value.code == 2
