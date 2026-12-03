"""重排：默认走 LLM listwise（零额外基础设施），可切到 API reranker。

LLM listwise 思路：把 RRF 融合后的 Top-N 片段编号后交给 LLM，让它只输出编号顺序。
比逐对打分便宜，也比纯向量排序准。失败时回退到 RRF 顺序并记录降级原因。
"""

from __future__ import annotations

import httpx

from app.config import settings
from app.llm import LLMError, get_llm
from app.logging import logger
from app.schemas import RetrievedChunk

MAX_CANDIDATES = 20
SNIPPET_CHARS = 320

_SYSTEM = (
    "你是安全情报检索结果的重排器。给定用户问题和若干候选片段，"
    "按片段与问题的相关性从高到低排序。"
    "优先考虑：直接回答问题的、包含具体 CVE/产品/版本的、时效性更强的。"
    '只输出 JSON，格式为 {"order": [编号,...]}，必须包含全部编号且不重复，不要输出解释。'
)


def _snippet(text: str, limit: int = SNIPPET_CHARS) -> str:
    text = " ".join((text or "").split())
    return text[:limit]


async def rerank(
    query: str,
    candidates: list[RetrievedChunk],
    top_k: int,
) -> tuple[list[RetrievedChunk], bool, str | None]:
    """返回 (重排后的结果, 是否启用重排, 降级原因)。"""
    if not candidates:
        return [], False, None

    backend = (settings.rerank_backend or "llm").lower()
    if backend == "none" or len(candidates) <= 1:
        return candidates[:top_k], False, None

    head = candidates[:MAX_CANDIDATES]
    tail = candidates[MAX_CANDIDATES:]

    if backend == "api":
        ordered, reason = await _rerank_api(query, head)
    else:
        ordered, reason = await _rerank_llm(query, head)

    if ordered is None:
        logger.warning(f"重排降级为 RRF 顺序: {reason}")
        return candidates[:top_k], False, reason

    merged = ordered + tail
    for i, chunk in enumerate(merged):
        chunk.rank = i
    return merged[:top_k], True, None


# ---------------------------------------------------------------- LLM listwise

async def _rerank_llm(
    query: str, candidates: list[RetrievedChunk]
) -> tuple[list[RetrievedChunk] | None, str | None]:
    listing = "\n".join(
        f"[{i + 1}] ({c.doc_type} | {c.source_name}) {_snippet(c.text)}"
        for i, c in enumerate(candidates)
    )
    messages = [
        {"role": "system", "content": _SYSTEM},
        {"role": "user", "content": f"用户问题：{query}\n\n候选片段：\n{listing}"},
    ]
    try:
        data, _ = await get_llm().chat_json(messages, fallback=None)
    except LLMError as exc:
        return None, f"rerank_llm_failed: {exc}"

    order = data.get("order") if isinstance(data, dict) else None
    if not isinstance(order, list) or not order:
        return None, "rerank_invalid_output"

    seen: set[int] = set()
    result: list[RetrievedChunk] = []
    for raw in order:
        try:
            idx = int(raw) - 1
        except (TypeError, ValueError):
            continue
        if 0 <= idx < len(candidates) and idx not in seen:
            seen.add(idx)
            chunk = candidates[idx]
            chunk.rerank_score = 1.0 - (len(result) / max(len(candidates), 1))
            result.append(chunk)

    # LLM 漏掉的候选补在后面，避免丢结果
    for idx, chunk in enumerate(candidates):
        if idx not in seen:
            result.append(chunk)

    if not result:
        return None, "rerank_empty"
    return result, None


# ---------------------------------------------------------------- API reranker

async def _rerank_api(
    query: str, candidates: list[RetrievedChunk]
) -> tuple[list[RetrievedChunk] | None, str | None]:
    if not settings.rerank_base_url:
        return None, "rerank_api_not_configured"
    payload = {
        "model": settings.rerank_model,
        "query": query,
        "documents": [_snippet(c.text, 1000) for c in candidates],
        "top_n": len(candidates),
    }
    try:
        async with httpx.AsyncClient(timeout=settings.rerank_timeout_seconds) as client:
            resp = await client.post(
                settings.rerank_base_url,
                headers={
                    "Authorization": f"Bearer {settings.rerank_api_key}",
                    "Content-Type": "application/json",
                },
                json=payload,
            )
        if resp.status_code >= 400:
            return None, f"rerank_api_http_{resp.status_code}"
        results = resp.json().get("results") or []
    except Exception as exc:  # noqa: BLE001
        return None, f"rerank_api_error: {exc}"

    if not results:
        return None, "rerank_api_empty"

    ordered: list[RetrievedChunk] = []
    for item in sorted(results, key=lambda r: r.get("relevance_score", 0), reverse=True):
        idx = int(item.get("index", -1))
        if 0 <= idx < len(candidates):
            chunk = candidates[idx]
            chunk.rerank_score = float(item.get("relevance_score") or 0.0)
            ordered.append(chunk)
    return (ordered or None), (None if ordered else "rerank_api_no_index")
