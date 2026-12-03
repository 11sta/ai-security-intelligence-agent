"""Synthesizer 节点：把草稿定稿为带连续编号引用的最终回答。"""

from __future__ import annotations

import re
import time

from langchain_core.messages import AIMessage

from app.graph.evidence_view import (
    QA_EVIDENCE_LIMIT,
    evidence_indices,
    evidence_question,
    structured_cve_view,
    structured_field_locations,
)
from app.graph.nodes._base import record_step

_CITE_RE = re.compile(r"\[(\d+)\]")

_DEFAULT_FOLLOWUPS = [
    "目前是否有已验证的 POC？",
    "应如何核查受影响版本？",
    "是否存在已确认的攻击链？",
]


async def synthesizer(state: dict, config: dict | None = None) -> dict:
    started = time.perf_counter()
    draft = (state.get("draft_answer") or "").strip()
    evidence = list(state.get("evidence") or [])

    # 按出现顺序收集引用的证据编号，并压紧为 1..n
    used: list[int] = []
    question = evidence_question(state)
    visible_ids = set(evidence_indices(evidence, question, QA_EVIDENCE_LIMIT))
    for raw in _CITE_RE.findall(draft):
        idx = int(raw)
        if idx in visible_ids and idx not in used:
            used.append(idx)

    mapping = {old: new for new, old in enumerate(used, start=1)}

    def _sub(match: re.Match) -> str:
        old = int(match.group(1))
        return f"[{mapping[old]}]" if old in mapping else ""

    final = _CITE_RE.sub(_sub, draft).strip() or "现有证据不足以支持该回答。"

    citations: list[dict] = []
    for old, new in mapping.items():
        ev = evidence[old - 1]
        citation = {
            "index": new,
            "title": ev.get("title") or "",
            "url": ev.get("url") or "",
            "source_name": ev.get("source_name") or "",
            "doc_type": ev.get("doc_type") or "other",
            "published_at": ev.get("published_at"),
            "quote": (ev.get("text") or "")[:400],
            "score": float(ev.get("score") or 0),
            "support_type": "direct",
        }
        if ev.get("evidence_type") == "structured_cve":
            shown_fields, omitted_fields, field_text = structured_cve_view(ev, question)
            citation.update(
                {
                    "evidence_type": "structured_cve",
                    "record_id": ev.get("record_id"),
                    "structured_fields": shown_fields,
                    "omitted_structured_fields": omitted_fields,
                    "structured_field_locations": structured_field_locations(ev, question),
                    "quote": field_text[:400],
                    "source_documents": ev.get("source_documents") or [],
                }
            )
        elif ev.get("evidence_type") == "structured_record":
            citation.update(
                {
                    "evidence_type": "structured_record",
                    "record_type": ev.get("record_type"),
                    "record_id": ev.get("record_id"),
                    "structured_fields": ev.get("structured_fields") or {},
                }
            )
        else:
            citation.update(
                {
                    "evidence_type": "chunk",
                    "chunk_id": ev.get("chunk_id"),
                    "document_id": ev.get("document_id"),
                }
            )
        citations.append(citation)

    verdict = state.get("critic_verdict") or {}
    if verdict:
        confidence = (
            0.35 * float(verdict.get("faithfulness_score") or 0)
            + 0.30 * float(verdict.get("citation_precision") or 0)
            + 0.20 * float(verdict.get("coverage_score") or 0)
            + 0.15 * min(1.0, len(citations) / 3)
        )
    else:
        # Critic 被快速通道跳过：按引用覆盖给保守置信度
        confidence = (0.55 + 0.35 * min(1.0, len(citations) / 3)) if citations else 0.35

    return {
        "final_answer": final,
        "citations": citations,
        "confidence": round(confidence, 3),
        "suggested_followups": list(_DEFAULT_FOLLOWUPS),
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
