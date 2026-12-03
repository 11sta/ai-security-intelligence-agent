"""稀疏（关键词）向量：纯本地计算，零外部依赖。

为什么需要它：
  bge-m3 的 sparse 输出需要模型服务；为了"没有 embedding 服务也能演示"，
  这里用 hashed 词频向量自建一个关键词通道：
    - 英文/包名/版本号 → 小写词
    - 中文 → 单字 + 相邻二字（bigram），对中文短查询召回效果好
    - CVE 编号 → 整体作为一个 token（精确匹配的关键）
  哈希到固定维度后做 sublinear TF + L2 归一化，直接存成 Qdrant sparse vector。

这个通道让系统在 EMBEDDING_BACKEND=none 时仍然可用（降级为纯关键词检索）。
"""

from __future__ import annotations

import math
import re
import zlib

from qdrant_client.http import models as qm

# 每 chunk 最多保留的稀疏维度
MAX_TERMS = 256
# 哈希空间大小（1M，碰撞概率可忽略）
HASH_SPACE = 1 << 20

_WORD_RE = re.compile(r"[A-Za-z][A-Za-z0-9_\-\.]{1,40}")
_CJK_RE = re.compile(r"[\u4e00-\u9fff]+")
_NUM_RE = re.compile(r"\b\d{2,}\b")
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)

_STOPWORDS = {
    "the",
    "and",
    "for",
    "with",
    "that",
    "this",
    "from",
    "are",
    "was",
    "were",
    "has",
    "have",
    "had",
    "not",
    "but",
    "can",
    "will",
    "would",
    "could",
    "should",
    "than",
    "then",
    "there",
    "their",
    "which",
    "when",
    "what",
    "into",
    "onto",
    "all",
    "any",
    "may",
    "via",
    "use",
    "used",
    "using",
    "also",
    "such",
    "its",
    "它",
    "的",
    "了",
    "和",
    "与",
    "在",
    "是",
    "有",
    "被",
    "对",
    "为",
    "等",
}


def tokenize(text: str) -> list[str]:
    """把文本切成检索用的 token（英文词 + 中文单字/双字 + CVE 号）。"""
    if not text:
        return []
    tokens: list[str] = []

    for cve in _CVE_RE.findall(text):
        tokens.append(cve.lower())

    for word in _WORD_RE.findall(text):
        w = word.lower().strip(".-_")
        if len(w) >= 2 and w not in _STOPWORDS:
            tokens.append(w)

    for seg in _CJK_RE.findall(text):
        for ch in seg:
            if ch not in _STOPWORDS:
                tokens.append(ch)
        for i in range(len(seg) - 1):
            tokens.append(seg[i : i + 2])

    for num in _NUM_RE.findall(text):
        tokens.append(num)

    return tokens


def _hash(token: str) -> int:
    return zlib.crc32(token.encode("utf-8")) % HASH_SPACE


def sparse_vector(text: str) -> qm.SparseVector:
    """文本 → Qdrant SparseVector（sublinear TF + L2 归一化）。"""
    counts: dict[int, int] = {}
    for tok in tokenize(text):
        idx = _hash(tok)
        counts[idx] = counts.get(idx, 0) + 1

    if not counts:
        return qm.SparseVector(indices=[], values=[])

    # 取权重最高的 MAX_TERMS 个
    items = sorted(counts.items(), key=lambda kv: kv[1], reverse=True)[:MAX_TERMS]
    indices = [i for i, _ in items]
    raw = [1.0 + math.log(c) for _, c in items]
    norm = math.sqrt(sum(v * v for v in raw)) or 1.0
    values = [v / norm for v in raw]
    return qm.SparseVector(indices=indices, values=values)


def sparse_to_lists(sv: qm.SparseVector) -> tuple[list[int], list[float]]:
    return list(sv.indices), list(sv.values)
