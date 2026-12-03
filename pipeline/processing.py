"""Deterministic plain-text cleaning; never execute HTML or fetch its links."""

from __future__ import annotations

import re
import unicodedata
from html.parser import HTMLParser

MAX_TEXT_BYTES = 4_000_000
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_BLOCKS = frozenset({"p", "div", "section", "article", "main", "li", "h1", "h2", "h3", "tr"})
_SKIP = frozenset({"script", "style", "head", "nav", "footer", "noscript", "iframe", "svg"})


def normalize_text(text: str) -> str:
    """NFC and stable line endings; preserve case, paragraph and code indentation."""
    if len(text.encode("utf-8")) > MAX_TEXT_BYTES or "\x00" in text:
        raise ValueError("text exceeds budget or contains NUL")
    text = unicodedata.normalize("NFC", text).replace("\r\n", "\n").replace("\r", "\n")
    text = "\n".join(line.rstrip(" \t") for line in text.split("\n"))
    text = re.sub(r"\n{3,}", "\n\n", text).strip("\n")
    if not text.strip():
        raise ValueError("empty normalized body")
    return text


class _ArticleText(HTMLParser):
    def __init__(self, selector_id: str | None) -> None:
        super().__init__(convert_charrefs=True)
        self.selector_id = selector_id
        self.stack: list[tuple[str, bool, bool]] = []
        self.parts: list[str] = []
        self.selected = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        skipped = tag in _SKIP or attributes.get("aria-hidden") == "true" or "hidden" in attributes
        target = attributes.get("id") == self.selector_id if self.selector_id else tag in {"article", "main"}
        if tag in {"br", "hr"}:
            if self._visible():
                self.parts.append("\n")
            return
        if tag in {"meta", "link", "img", "input", "source", "wbr", "area", "embed", "param"}:
            return
        self.stack.append((tag, skipped, target))
        if target:
            self.selected = True
        if self._visible() and tag in _BLOCKS | {"pre"}:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if self._visible() and tag in _BLOCKS | {"pre"}:
            self.parts.append("\n")
        for index in range(len(self.stack) - 1, -1, -1):
            if self.stack[index][0] == tag:
                del self.stack[index:]
                break

    def _visible(self) -> bool:
        return any(target for _, _, target in self.stack) and not any(skipped for _, skipped, _ in self.stack)

    def handle_data(self, data: str) -> None:
        if self._visible():
            if any(tag == "pre" for tag, _, _ in self.stack):
                self.parts.append(data)
            else:
                self.parts.append(re.sub(r"\s+", " ", data))


def html_body(content: bytes, *, selector_id: str | None = None, charset: str = "utf-8") -> str:
    if len(content) > MAX_TEXT_BYTES or charset.lower() not in {"utf-8", "gbk", "gb2312"}:
        raise ValueError("unverified HTML encoding or oversized response")
    parser = _ArticleText(selector_id)
    parser.feed(content.decode(charset))
    parser.close()
    if not parser.selected:
        raise ValueError("article/main or configured content id required; no whole-page fallback")
    return normalize_text("".join(parser.parts))


def extract_cves(text: str) -> tuple[str, ...]:
    if len(text.encode("utf-8")) > MAX_TEXT_BYTES:
        raise ValueError("text exceeds extraction budget")
    return tuple(sorted({match.upper() for match in _CVE.findall(text)}))


def declared_language(declaration: str | None) -> str:
    """Project a basic publisher tag into C String(8), never detect or truncate.

    The caller retains the full declaration in metadata. This validates only a
    conservative representable shape, not the full BCP47 language registry.
    """
    if (
        declaration
        and len(declaration) <= 8
        and re.fullmatch(r"[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})?", declaration)
    ):
        return declaration
    return "und"
