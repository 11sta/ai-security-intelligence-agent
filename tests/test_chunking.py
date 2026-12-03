"""分块与稀疏向量的单元测试。"""

from __future__ import annotations

from app.rag.chunking import chunk_document, estimate_tokens
from app.rag.sparse import sparse_vector, tokenize


def test_estimate_tokens_counts_chinese_and_english() -> None:
    assert estimate_tokens("提示词注入") == 5
    assert estimate_tokens("prompt injection") == 2
    assert estimate_tokens("") == 0


def test_tokenize_extracts_cve_as_single_token() -> None:
    tokens = tokenize("修复 CVE-2021-44228 的 JNDI 问题")
    assert "cve-2021-44228" in tokens
    assert "jndi" in tokens


def test_tokenize_produces_cjk_bigrams() -> None:
    tokens = tokenize("提示词注入")
    assert "提示" in tokens
    assert "注入" in tokens


def test_sparse_vector_is_l2_normalized() -> None:
    vector = sparse_vector("ollama 路径穿越漏洞导致远程代码执行 CVE-2024-37032")
    assert vector.indices
    norm = sum(v * v for v in vector.values) ** 0.5
    assert abs(norm - 1.0) < 1e-6


def test_sparse_vector_empty_text() -> None:
    vector = sparse_vector("")
    assert vector.indices == []


def test_chunk_document_emits_meta_and_body() -> None:
    chunks = chunk_document(
        title="Ollama 路径穿越漏洞",
        body_text="段落一。\n\n段落二，描述利用条件与修复建议。",
        doc_type="advisory",
        summary="Ollama 存在路径穿越漏洞",
        metadata={"source_name": "NVD", "cve_ids": ["CVE-2024-37032"], "severity": "critical"},
    )
    assert chunks[0].chunk_type == "meta"
    assert "CVE-2024-37032" in chunks[0].text
    assert any(c.chunk_type == "body" for c in chunks)
    assert [c.chunk_index for c in chunks] == list(range(len(chunks)))


def test_chunk_long_body_splits_and_respects_size() -> None:
    body = "\n\n".join("这是一段用于测试分块逻辑的安全情报内容。" * 12 for _ in range(6))
    chunks = chunk_document(title="长文档", body_text=body, doc_type="blog", chunk_size=400, overlap=50)
    bodies = [c for c in chunks if c.chunk_type == "body"]
    assert len(bodies) > 1
    assert all(len(c.text) <= 500 for c in bodies)


def test_chunk_empty_body_still_produces_something() -> None:
    chunks = chunk_document(title="只有标题", body_text="", doc_type="other")
    assert len(chunks) == 1
    assert chunks[0].chunk_type == "meta"
