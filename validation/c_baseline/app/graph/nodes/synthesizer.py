"""Synthesizer 节点：把草稿定稿为带连续编号引用的最终回答。"""

from __future__ import annotations

import re
import time

from langchain_core.messages import AIMessage

from app.graph.nodes._base import record_step
from app.graph.prompts import FOLLOWUP_SYSTEM
from app.llm import LLMError, get_llm

_CITE_RE = re.compile(r"\[(\d+)\]")

_DEFAULT_FOLLOWUPS = [
    "这个漏洞有哪些可用的 POC？",
    "受影响的资产应该怎么处置？",
    "有没有相关的攻击链分析？",
]


async def _followups(state: dict, answer: str) -> list[str]:
    question = state.get("question") or ""
    try:
        data, _ = await get_llm().chat_json(
            [
                {"role": "system", "content": FOLLOWUP_SYSTEM},
                {"role": "user", "content": f"用户问题：{question}\n\n回答摘要：{answer[:800]}"},
            ],
            fallback={},
        )
        items = data.get("questions")
        if isinstance(items, list):
            cleaned = [str(q)[:40] for q in items if str(q).strip()][:3]
            if cleaned:
                return cleaned
    except LLMError:
        pass
    return list(_DEFAULT_FOLLOWUPS)


async def synthesizer(state: dict, config: dict | None = None) -> dict:
    started = time.perf_counter()
    draft = (state.get("draft_answer") or "").strip()
    evidence = list(state.get("evidence") or [])

    # 按出现顺序收集引用的证据编号，并压紧为 1..n
    used: list[int] = []
    for raw in _CITE_RE.findall(draft):
        idx = int(raw)
        if 1 <= idx <= len(evidence) and idx not in used:
            used.append(idx)

    mapping = {old: new for new, old in enumerate(used, start=1)}

    def _sub(match: re.Match) -> str:
        old = int(match.group(1))
        return f"[{mapping[old]}]" if old in mapping else ""

    final = _CITE_RE.sub(_sub, draft).strip() or draft

    citations: list[dict] = []
    for old, new in mapping.items():
        ev = evidence[old - 1]
        citations.append(
            {
                "index": new,
                "chunk_id": ev.get("chunk_id") or "",
                "document_id": ev.get("document_id") or "",
                "title": ev.get("title") or "",
                "url": ev.get("url") or "",
                "source_name": ev.get("source_name") or "",
                "doc_type": ev.get("doc_type") or "other",
                "published_at": ev.get("published_at"),
                "quote": (ev.get("text") or "")[:400],
                "score": float(ev.get("score") or 0),
                "support_type": "direct",
            }
        )

    verdict = state.get("critic_verdict") or {}
    confidence = (
        0.35 * float(verdict.get("faithfulness_score") or 0)
        + 0.30 * float(verdict.get("citation_precision") or 0)
        + 0.20 * float(verdict.get("coverage_score") or 0)
        + 0.15 * min(1.0, len(citations) / 3)
    )

    followups = await _followups(state, final)

    return {
        "final_answer": final,
        "citations": citations,
        "confidence": round(confidence, 3),
        "suggested_followups": followups,
        "messages": [AIMessage(content=final[:2000])],
        "steps": [
            record_step(
                state,
                "synthesizer",
                f"定稿 {len(final)} 字，{len(citations)} 条可溯源引用（置信度 {confidence:.0%}）",
                started,
            )
        ],
    }
