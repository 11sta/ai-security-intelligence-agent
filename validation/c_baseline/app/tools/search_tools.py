"""检索类工具（只读）。"""

from __future__ import annotations

from typing import Any

from app.logging import logger
from app.rag.retriever import get_retriever
from app.repo.cves import get_cve_detail, list_attack_chains, list_cves
from app.repo.documents import get_document, list_sources
from app.repo.stats import overview
from app.tools.registry import ToolSpec, register

MAX_RESULT_CHARS = 400


def _compact(chunks: list) -> list[dict[str, Any]]:
    out = []
    for c in chunks:
        out.append(
            {
                "chunk_id": c.chunk_id,
                "document_id": c.document_id,
                "title": c.title,
                "url": c.url,
                "doc_type": c.doc_type,
                "source_name": c.source_name,
                "published_at": c.published_at.isoformat() if c.published_at else None,
                "score": round(c.score, 4),
                "cve_ids": c.cve_ids,
                "ai_security_category": c.ai_security_category,
                "text": c.text[:MAX_RESULT_CHARS],
            }
        )
    return out


# ---------------------------------------------------------------- 检索

async def hybrid_search(
    query: str,
    top_k: int = 8,
    doc_types: list[str] | None = None,
    ai_security_only: bool = False,
) -> dict[str, Any]:
    """混合检索（dense + sparse + RRF + 重排）。"""
    result = await get_retriever().retrieve(
        query, top_k=int(top_k), doc_types=doc_types, ai_security_only=bool(ai_security_only)
    )
    return {
        "tool": "hybrid_search",
        "query": query,
        "results": _compact(result.chunks),
        "stats": result.stats.model_dump(),
    }


async def keyword_search(query: str, top_k: int = 8, doc_types: list[str] | None = None) -> dict[str, Any]:
    """纯关键词检索（不做向量召回），用于混合检索失败时降级。"""
    result = await get_retriever().retrieve(
        query, top_k=int(top_k), doc_types=doc_types, use_rerank=False
    )
    return {
        "tool": "keyword_search",
        "query": query,
        "results": _compact(result.chunks),
        "stats": result.stats.model_dump(),
    }


async def ai_security_search(query: str, top_k: int = 8) -> dict[str, Any]:
    """只在 AI 安全领域情报内检索（赛题核心范围）。"""
    result = await get_retriever().retrieve(query, top_k=int(top_k), ai_security_only=True)
    return {
        "tool": "ai_security_search",
        "query": query,
        "results": _compact(result.chunks),
        "stats": result.stats.model_dump(),
    }


async def code_search(query: str, top_k: int = 6) -> dict[str, Any]:
    """在 POC 代码片段中检索。"""
    result = await get_retriever().retrieve(query, top_k=int(top_k), doc_types=["poc"])
    return {"tool": "code_search", "query": query, "results": _compact(result.chunks)}


# ---------------------------------------------------------------- 结构化情报

async def fetch_document(document_id: str) -> dict[str, Any]:
    """按 ID 取文档全文（用于引用溯源与细节追问）。"""
    doc = await get_document(document_id, include_body=True)
    if not doc:
        return {"tool": "fetch_document", "found": False, "document_id": document_id}
    return {"tool": "fetch_document", "found": True, "document": doc.model_dump(mode="json")}


async def cve_lookup(cve_id: str) -> dict[str, Any]:
    """查单个 CVE 的完整档案：CVSS、受影响版本、POC、论文、资产、攻击链。"""
    detail = await get_cve_detail(cve_id)
    if not detail:
        return {"tool": "cve_lookup", "found": False, "cve_id": cve_id}
    return {"tool": "cve_lookup", "found": True, **detail}


async def list_ai_security_cves(severity: str | None = None, limit: int = 20) -> dict[str, Any]:
    """列出 AI 安全领域的高危 CVE（按 CVSS 排序）。"""
    items, _meta = await list_cves(
        page=1, page_size=int(limit), severity=severity, ai_security_only=True
    )
    return {"tool": "list_ai_security_cves", "items": [i.model_dump(mode="json") for i in items]}


async def recent_documents(limit: int = 10) -> dict[str, Any]:
    """最近采集到的情报（按发布时间倒序），用于回答"最近有什么新情报"。"""
    items, _meta = await list_documents(page=1, page_size=int(limit))
    return {"tool": "recent_documents", "items": [i.model_dump(mode="json") for i in items]}


async def recent_attack_chains(cve_id: str | None = None, limit: int = 10) -> dict[str, Any]:
    """取已生成的攻击链。"""
    chains = await list_attack_chains(cve_id=cve_id, limit=int(limit))
    return {"tool": "recent_attack_chains", "items": [c.model_dump() for c in chains]}


async def corpus_status() -> dict[str, Any]:
    """知识库与采集源现状（回答"系统里有什么数据"这类元问题）。"""
    stats = await overview()
    sources = await list_sources()
    return {
        "tool": "corpus_status",
        "stats": stats.model_dump(),
        "sources": [s.model_dump(mode="json") for s in sources],
    }


def register_search_tools() -> None:
    register(
        ToolSpec(
            name="hybrid_search",
            description="混合语义检索，融合向量召回与关键词召回，适合大多数问题",
            args={"query": "检索式（字符串）", "top_k": "返回条数，默认 8"},
            handler=hybrid_search,
            fallbacks=["keyword_search"],
            timeout=45.0,
        )
    )
    register(
        ToolSpec(
            name="keyword_search",
            description="纯关键词检索，用于混合检索不可用时兜底",
            args={"query": "检索式", "top_k": "返回条数，默认 8"},
            handler=keyword_search,
            timeout=30.0,
        )
    )
    register(
        ToolSpec(
            name="ai_security_search",
            description="只在 AI 安全领域情报（AI 框架漏洞/提示注入/数据投毒/供应链）内检索",
            args={"query": "检索式", "top_k": "返回条数，默认 8"},
            handler=ai_security_search,
            fallbacks=["hybrid_search"],
            timeout=45.0,
        )
    )
    register(
        ToolSpec(
            name="code_search",
            description="在 POC 验证代码中检索，用于回答“有没有现成利用代码”",
            args={"query": "检索式", "top_k": "返回条数，默认 6"},
            handler=code_search,
            timeout=30.0,
        )
    )
    register(
        ToolSpec(
            name="fetch_document",
            description="按 document_id 取原文全文，用于引用溯源",
            args={"document_id": "文档 ID"},
            handler=fetch_document,
            timeout=15.0,
        )
    )
    register(
        ToolSpec(
            name="cve_lookup",
            description="查询单个 CVE 的完整档案（CVSS/受影响版本/POC/论文/受影响资产/攻击链）",
            args={"cve_id": "形如 CVE-2021-44228"},
            handler=cve_lookup,
            timeout=20.0,
        )
    )
    register(
        ToolSpec(
            name="list_ai_security_cves",
            description="列出 AI 安全领域高危漏洞榜单",
            args={"severity": "critical|high，可选", "limit": "条数，默认 20"},
            handler=list_ai_security_cves,
            timeout=20.0,
        )
    )
    register(
        ToolSpec(
            name="recent_documents",
            description="按发布时间倒序列出最近采集到的情报",
            args={"limit": "条数，默认 10"},
            handler=recent_documents,
            timeout=20.0,
        )
    )
    register(
        ToolSpec(
            name="recent_attack_chains",
            description="取已生成的攻击链（含 ATT&CK 技术编号与证据）",
            args={"cve_id": "可选，限定某个 CVE", "limit": "条数，默认 10"},
            handler=recent_attack_chains,
            timeout=20.0,
        )
    )
    register(
        ToolSpec(
            name="corpus_status",
            description="查看知识库规模、采集源状态与索引进度",
            args={},
            handler=corpus_status,
            timeout=20.0,
        )
    )
    logger.debug("检索类工具已注册")
