"""One registered CAC publication's HTML, not policy discovery or legal advice.

Selectors were inspected in retained bytes (raw SHA256 7fae988c064dde72c95e96e
5727bf9abee4b3a5a1ea817606a9ca1f97ffac54b). No approved sample, current legal
validity, update version, timezone or completeness of the policy corpus is inferred.
"""

from __future__ import annotations

import re
from datetime import date
from html.parser import HTMLParser
from typing import Literal

from pipeline.contracts import DocumentFact, Evidence
from pipeline.processing import declared_language, extract_cves, html_body, normalize_text

CAC_GENAI_URL = "https://www.cac.gov.cn/2023-07/13/c_1690898327029107.htm"
_VOID = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)
_HIDDEN = frozenset({"head", "script", "style", "nav", "footer", "noscript", "iframe", "svg"})
_METADATA = frozenset({"title", "publication", "publisher"})


class _Structure(HTMLParser):
    """Bounded structural audit before invoking the existing plaintext cleaner."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[tuple[str, bool, str | None]] = []
        self.counts: dict[str, int] = {}
        self.closed: set[str] = set()
        self.parts: dict[str, list[str]] = {key: [] for key in _METADATA}
        self.language: str | None = None
        self.nodes = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.nodes += 1
        if self.nodes > 20_000 or len(self.stack) >= 64:
            raise ValueError("policy HTML structure budget exceeded")
        if len({name for name, _ in attrs}) != len(attrs):
            raise ValueError("ambiguous duplicate HTML attribute")
        attributes = dict(attrs)
        if "next" in (attributes.get("rel") or "").split():
            raise ValueError("policy next-page reference is unvalidated")
        classes = (attributes.get("class") or "").split()
        hidden = (
            tag in _HIDDEN
            or "hidden" in attributes
            or attributes.get("aria-hidden") == "true"
            or any(blocked for _, blocked, _ in self.stack)
        )
        if tag == "html":
            self.counts["html"] = self.counts.get("html", 0) + 1
            self.language = attributes.get("lang")
        field = None
        if tag == "div" and "main-title" in classes:
            field = "heading"
        elif tag == "div" and "main-content" in classes:
            field = "content"
        elif tag == "h1" and "title" in classes:
            field = "title"
            if not any(key == "heading" for _, _, key in self.stack):
                raise ValueError("policy title outside publisher heading")
        elif attributes.get("id") in {"BodyLabel", "pubtime", "source"}:
            target, required_tag = {
                "BodyLabel": ("body", "div"),
                "pubtime": ("publication", "span"),
                "source": ("publisher", "span"),
            }[str(attributes["id"])]
            if tag != required_tag:
                raise ValueError("unexpected policy field element")
            field = target
            if target == "body" and not any(key == "content" for _, _, key in self.stack):
                raise ValueError("policy body outside publisher content")
        elif "zwfenye" in classes:
            if (
                tag != "div"
                or not any(key == "content" for _, _, key in self.stack)
                or any(key == "body" for _, _, key in self.stack)
                or "body" not in self.closed
            ):
                raise ValueError("unexpected policy pagination boundary")
            field = "pagination"
        if field is not None:
            self.counts[field] = self.counts.get(field, 0) + 1
            if self.counts[field] > 1 or hidden:
                raise ValueError("ambiguous or hidden policy field")
        if any(key == "pagination" for _, _, key in self.stack) and tag in {
            "a",
            "button",
            "input",
            "iframe",
        }:
            raise ValueError("policy pagination requires reviewed complete enumeration")
        if tag not in _VOID:
            self.stack.append((tag, hidden, field))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag not in _VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        for index in range(len(self.stack) - 1, -1, -1):
            if self.stack[index][0] == tag:
                if any(field is not None for _, _, field in self.stack[index + 1 :]):
                    raise ValueError("unclosed policy field")
                field = self.stack[index][2]
                if field is not None:
                    self.closed.add(field)
                del self.stack[index:]
                return

    def handle_data(self, data: str) -> None:
        if any(key == "pagination" for _, _, key in self.stack) and data.strip():
            raise ValueError("nonempty policy pagination is unvalidated")
        if any(hidden for _, hidden, _ in self.stack):
            return
        for _, _, field in self.stack:
            if field is not None and field in self.parts:
                self.parts[field].append(data)

    def finish(self) -> None:
        if self.counts.get("html") != 1 or any(
            self.counts.get(key) != 1 or key not in self.closed for key in ("title", "body", "pagination")
        ):
            raise ValueError("missing, unclosed or ambiguous policy body/heading/pagination")
        if any(field is not None for _, _, field in self.stack):
            raise ValueError("unclosed policy structure")

    def text(self, field: Literal["title", "publication", "publisher"]) -> str | None:
        return " ".join("".join(self.parts[field]).split()) or None


def parse_policy_html(
    content: bytes, *, evidence: Evidence, charset: str = "utf-8"
) -> tuple[DocumentFact, ...]:
    """Extract the single registered HTML body; never fetch links/attachments."""
    if evidence.source_id != "cac_genai_2023" or evidence.locator != CAC_GENAI_URL:
        raise ValueError("policy source identity differs from registered publication")
    if not content or len(content) > 3_000_000 or charset.lower() != "utf-8" or b"\x00" in content:
        raise ValueError("empty, oversized or unvalidated policy encoding")
    structure = _Structure()
    structure.feed(content.decode("utf-8"))
    structure.close()
    structure.finish()
    title = structure.text("title")
    if title is None:
        raise ValueError("missing policy title")
    publication = structure.text("publication")
    if publication is not None:
        # Validate the observed publisher format but do NOT attach an invented
        # timezone or mistake publication for effective/updated time.
        parts = re.fullmatch(r"(\d{4})年(\d{2})月(\d{2})日 (\d{2}):(\d{2})", publication)
        if parts is None:
            raise ValueError("unvalidated policy publication format")
        year, month, day, hour, minute = (int(part) for part in parts.groups())
        date(year, month, day)
        if hour > 23 or minute > 59:
            raise ValueError("invalid policy publication clock")
    body = normalize_text(html_body(content, selector_id="BodyLabel"))
    return (
        DocumentFact(
            external_id="c_1690898327029107",
            doc_type="regulation",
            title=title,
            body_text=body,
            body_kind="full_text",
            url=CAC_GENAI_URL,
            evidence=evidence,
            lang=declared_language(structure.language),
            cve_ids=extract_cves(title + "\n" + body),
            metadata={
                "publisher": structure.text("publisher"),
                "publisher_language": structure.language,
                "publication_declared": publication,
                "publication_timezone": None,
                "body_scope": "single captured official HTML BodyLabel; attachments not fetched",
                "enumeration_scope": "one registered publication, not all policies",
                "current_legal_status": "not verified",
                "withdrawal_status": "not checked; absence is not withdrawal",
            },
        ),
    )
