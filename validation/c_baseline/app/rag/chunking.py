"""分块策略：按文档类型切分，生成 meta / body / code 三类块。

要点：
- meta 块承载结构化字段（CVE 号、厂商、产品、严重度、日期、AI 安全分类），
  这类字段是安全情报检索里最高频的过滤/匹配目标，单独成块能显著提升召回。
- body 块按段落贪心打包 + 尾部重叠，避免切断语义。
- POC 语料单独走 code 块，代码不跨函数/段落切。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from app.config import settings

_PARAGRAPH_RE = re.compile(r"\n\s*\n+")
_SENTENCE_RE = re.compile(r"(?<=[。！？；\.\!\?;])\s*")
_SECTION_RE = re.compile(r"^\s*(?:#{1,4}\s*)?((?:\d+\.)+\d*|[一二三四五六七八九十]+[、.．])\s*(.{0,60})")
_TOKEN_RE = re.compile(r"[\u4e00-\u9fff]|[A-Za-z][A-Za-z0-9_\-\.]*|\d+")


@dataclass
class ChunkData:
    chunk_index: int
    chunk_type: str          # meta | body | code
    text: str
    token_count: int
    section_path: str | None = None
    meta: dict = field(default_factory=dict)


def estimate_tokens(text: str) -> int:
    """粗略 token 估算：中文按字、英文按词。用于分块与报表，不追求与 tokenizer 完全一致。"""
    return len(_TOKEN_RE.findall(text))


def _split_long(text: str, size: int) -> list[str]:
    """超长单段按句子再切。"""
    parts: list[str] = []
    buf = ""
    for sent in _SENTENCE_RE.split(text):
        if not sent:
            continue
        if len(buf) + len(sent) <= size:
            buf += sent
        else:
            if buf:
                parts.append(buf)
            # 单句本身超长 → 硬切
            while len(sent) > size:
                parts.append(sent[:size])
                sent = sent[size:]
            buf = sent
    if buf:
        parts.append(buf)
    return parts


def _pack(paragraphs: list[str], size: int, overlap: int) -> list[str]:
    chunks: list[str] = []
    buf = ""
    for para in paragraphs:
        para = para.strip()
        if not para:
            continue
        if len(para) > size:
            for piece in _split_long(para, size):
                if buf:
                    chunks.append(buf)
                    buf = ""
                chunks.append(piece)
            continue
        if len(buf) + len(para) + 2 <= size:
            buf = f"{buf}\n\n{para}" if buf else para
        else:
            chunks.append(buf)
            tail = buf[-overlap:] if overlap > 0 and len(buf) > overlap else ""
            buf = f"{tail}\n\n{para}" if tail else para
    if buf:
        chunks.append(buf)
    return chunks


def _meta_text(
    title: str,
    doc_type: str,
    summary: str | None,
    metadata: dict,
) -> str:
    lines = [f"标题：{title}", f"类型：{doc_type}"]
    src = metadata.get("source_name")
    if src:
        lines.append(f"来源：{src}")
    pub = metadata.get("published_at")
    if pub:
        lines.append(f"发布时间：{pub}")
    for label, key in (
        ("CVE 编号", "cve_ids"),
        ("厂商", "vendors"),
        ("产品", "products"),
        ("标签", "tags"),
    ):
        val = metadata.get(key)
        if val:
            lines.append(f"{label}：{'、'.join(str(v) for v in val)}")
    sev = metadata.get("severity")
    if sev and sev != "unknown":
        lines.append(f"严重度：{sev}")
    cat = metadata.get("ai_security_category")
    if cat and cat not in ("unknown", "none"):
        lines.append(f"AI 安全分类：{cat}")
    if summary:
        lines.append(f"摘要：{summary.strip()[:800]}")
    return "\n".join(lines)


def chunk_document(
    *,
    title: str,
    body_text: str,
    doc_type: str = "other",
    summary: str | None = None,
    metadata: dict | None = None,
    chunk_size: int | None = None,
    overlap: int | None = None,
) -> list[ChunkData]:
    """把一篇文档切成块。返回顺序即 chunk_index 顺序。"""
    size = chunk_size or settings.chunk_size
    ov = settings.chunk_overlap if overlap is None else overlap
    meta = metadata or {}

    chunks: list[ChunkData] = []

    # ① meta 块
    meta_text = _meta_text(title, doc_type, summary, meta)
    if meta_text.strip():
        chunks.append(
            ChunkData(
                chunk_index=0,
                chunk_type="meta",
                text=meta_text,
                token_count=estimate_tokens(meta_text),
                section_path="元数据",
                meta=meta,
            )
        )

    # ② 正文块
    body = (body_text or "").strip()
    if body:
        paragraphs = [p for p in _PARAGRAPH_RE.split(body) if p.strip()]
        is_code = doc_type == "poc"
        section_path: str | None = None
        for piece in _pack(paragraphs, size, ov):
            m = _SECTION_RE.match(piece.strip())
            if m:
                section_path = f"{m.group(1)} {m.group(2)}".strip()
            chunks.append(
                ChunkData(
                    chunk_index=len(chunks),
                    chunk_type="code" if is_code else "body",
                    text=piece,
                    token_count=estimate_tokens(piece),
                    section_path=section_path,
                    meta=meta,
                )
            )

    if not chunks:
        fallback = (title or "") + "\n" + (summary or "")
        chunks.append(
            ChunkData(
                chunk_index=0,
                chunk_type="meta",
                text=fallback.strip() or "(空文档)",
                token_count=estimate_tokens(fallback),
                section_path="元数据",
                meta=meta,
            )
        )

    return chunks
