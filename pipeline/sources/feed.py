"""Offline RSS/Atom document adapter; no automatic following of upstream links."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from email.utils import parsedate_to_datetime
from typing import Literal
from urllib.parse import unquote, urlsplit
from xml.etree.ElementTree import Element, tostring

from defusedxml.ElementTree import fromstring

from pipeline.contracts import DocType, DocumentFact, Evidence, web_url
from pipeline.processing import declared_language, extract_cves, normalize_text

MAX_FEED_BYTES = 2_000_000
ATOM = "{http://www.w3.org/2005/Atom}"
CONTENT = "{http://purl.org/rss/1.0/modules/content/}encoded"
OPEN_SEARCH = "{http://a9.com/-/spec/opensearch/1.1/}"
DC = "{http://purl.org/dc/elements/1.1/}"
XML_LANG = "{http://www.w3.org/XML/1998/namespace}lang"


@dataclass(frozen=True)
class FeedPolicy:
    """Registered publisher boundaries, NOT authority to fetch article links.

    A feed is only a provider-visible window. No full-history/withdrawal or
    source-readiness claims are made from a successful parse.
    """

    doc_type: Literal["community", "blog"]
    item_hosts: frozenset[str]
    item_path_prefix: str


def _origin(url: str, policy: FeedPolicy, *, item: bool) -> None:
    web_url(url)
    parts = urlsplit(url)
    if parts.hostname not in policy.item_hosts or "\\" in url:
        raise ValueError("feed reference outside registered publisher")
    path = unquote(parts.path, errors="strict")
    if (
        "\\" in path
        or any(ord(char) < 32 or ord(char) == 127 for char in path)
        or any(part in {".", ".."} for part in path.split("/"))
    ):
        raise ValueError("noncanonical feed reference path")
    if item and not parts.path.startswith(policy.item_path_prefix):
        raise ValueError("feed item outside registered content path")


def _text(node: Element, name: str) -> str:
    children = node.findall(name)
    if len(children) > 1:
        raise ValueError("ambiguous duplicate feed field")
    return "".join(children[0].itertext()).strip() if children else ""


def _feed_text(text: str) -> str:
    if "<" in text and ">" in text:
        from pipeline.processing import html_body

        return html_body(("<article>" + text + "</article>").encode())
    return normalize_text(text)


def _atom_body(entry: Element, inherited_language: str | None) -> tuple[str, str | None]:
    # RFC4287 text/html/xhtml semantics, never fetch atom:content src. Do not
    # mistake a literal code example in type=text for publisher markup.
    for name in (ATOM + "content", ATOM + "summary"):
        nodes = entry.findall(name)
        if len(nodes) > 1:
            raise ValueError("ambiguous Atom body")
        if not nodes:
            continue
        node = nodes[0]
        if "src" in node.attrib:
            raise ValueError("external Atom content requires separate reviewed capture")
        kind = node.attrib.get("type", "text")
        language = node.attrib.get(XML_LANG, inherited_language)
        if kind == "xhtml":
            children = list(node)
            namespace = "{http://www.w3.org/1999/xhtml}"
            if len(children) != 1 or children[0].tag != namespace + "div":
                raise ValueError("Atom XHTML requires one namespaced div")
            language = children[0].attrib.get(XML_LANG, language)
            for element in children[0].iter():
                if not element.tag.startswith(namespace):
                    raise ValueError("unexpected Atom XHTML namespace")
                element.tag = element.tag.removeprefix(namespace)
            return _feed_text(tostring(children[0], encoding="unicode")), language
        if kind not in {"text", "html"} or list(node):
            raise ValueError("unsupported Atom body type or child markup")
        value = node.text or ""
        if value.strip():
            return (_feed_text(value) if kind == "html" else normalize_text(value)), language
    raise ValueError("missing nonblank Atom body")


def _atom_url(entry: Element) -> str:
    # Prefer a single HTML representation, not the first arbitrary alternate
    # (which may be PDF or another language). Ambiguity requires source review.
    alternates = [
        node for node in entry.findall(ATOM + "link") if node.attrib.get("rel", "alternate") == "alternate"
    ]
    candidates = [
        node.attrib.get("href", "")
        for node in alternates
        if node.attrib.get("type", "text/html") in {"text/html", "application/xhtml+xml"}
    ]
    if alternates and len(candidates) != 1:
        raise ValueError("ambiguous or unsupported Atom document representation")
    return candidates[0] if candidates else _text(entry, ATOM + "id")


def parse_feed(
    content: bytes, *, evidence: Evidence, doc_type: DocType, policy: FeedPolicy | None = None
) -> tuple[DocumentFact, ...]:
    if not content or len(content) > MAX_FEED_BYTES:
        raise ValueError("empty or oversized feed")
    root = fromstring(content, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    # Bound processing/serialization depth as well as bytes. XML parsing itself
    # stays under the byte budget; this is not an OS-level memory sandbox.
    pending = [(root, 1)]
    nodes = 0
    while pending:
        node, depth = pending.pop()
        nodes += 1
        if depth > 64 or nodes > 20_000:
            raise ValueError("feed XML structure budget exceeded")
        pending.extend((child, depth + 1) for child in node)
    atom = root.tag == ATOM + "feed"
    if not atom and root.tag != "rss":
        raise ValueError("unsupported feed root")
    if policy is not None:
        if doc_type != policy.doc_type or not policy.item_hosts:
            raise ValueError("feed category/publisher policy mismatch")
        if not atom:
            channels = root.findall("channel")
            if root.attrib.get("version") != "2.0" or len(channels) != 1:
                raise ValueError("registered RSS requires a single RSS2 channel")
            _origin(_text(channels[0], "link"), policy, item=False)
            if not _text(channels[0], "title"):
                raise ValueError("missing registered RSS channel title")
        # A publisher's self link must not silently substitute a different feed.
        parent = root if atom else root.find("channel")
        if parent is None:
            raise ValueError("missing feed container")
        self_links = [
            node.attrib.get("href", "")
            for node in parent.findall(ATOM + "link")
            if node.attrib.get("rel") == "self"
        ]
        if any(url != evidence.locator for url in self_links):
            raise ValueError("feed self identity differs from capture endpoint")
    if any(node.attrib.get("rel") == "next" for node in root.iter(ATOM + "link")):
        raise ValueError("paginated Atom feed requires explicit complete enumeration")
    entries = root.findall(ATOM + "entry") if atom else root.findall("channel/item")
    total = _text(root, OPEN_SEARCH + "totalResults")
    if root.findall(OPEN_SEARCH + "totalResults") and (
        int(total) != len(entries) or _text(root, OPEN_SEARCH + "startIndex") != "0"
    ):
        raise ValueError("incomplete search result set")
    if len(entries) > 200:
        raise ValueError("feed entry budget exceeded")
    documents: list[DocumentFact] = []
    seen: set[str] = set()
    for entry in entries:
        if atom:
            url = _atom_url(entry)
            identity = _text(entry, ATOM + "id")
            title = _text(entry, ATOM + "title")
            body, language = _atom_body(entry, entry.attrib.get(XML_LANG, root.attrib.get(XML_LANG)))
            published = _text(entry, ATOM + "published")
            updated = _text(entry, ATOM + "updated")
            day = datetime.fromisoformat(published) if published else None
            modified = datetime.fromisoformat(updated) if updated else None
            authors = [_text(node, ATOM + "name") for node in entry.findall(ATOM + "author")]
        else:
            url = _text(entry, "link")
            identity = _text(entry, "guid") or url
            title = _text(entry, "title")
            body = _text(entry, CONTENT) or _text(entry, "description")
            published = _text(entry, "pubDate")
            day = parsedate_to_datetime(published) if published else None
            modified = None
            authors = [_text(entry, DC + "creator") or _text(entry, "author")]
            channel = root.find("channel")
            language = _text(channel, "language") if channel is not None else None
        if not identity or identity in seen:
            raise ValueError("missing or duplicate feed identity")
        seen.add(identity)
        if policy is not None:
            _origin(url, policy, item=True)
        text = body if atom else _feed_text(body)
        documents.append(
            DocumentFact(
                external_id=identity,
                doc_type=doc_type,
                title=title,
                body_text=text,
                body_kind="excerpt",
                url=url,
                evidence=evidence,
                lang=declared_language(language),
                author=", ".join(name for name in authors if name) or None,
                published_at=day,
                modified_at=modified,
                cve_ids=extract_cves(title + "\n" + text),
                metadata={
                    "feed_scope": "provider-visible feed, not proven complete history",
                    "withdrawal_status": "not checked; absence is not withdrawal",
                    "source_role": "community_signal" if doc_type == "community" else "document",
                    "publisher_language": language,
                    "language_basis": "publisher declaration; not detected" if language else "unknown",
                },
            )
        )
    return tuple(documents)
