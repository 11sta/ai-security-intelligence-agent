"""Fallback 节点：降级收口。

原则：宁可在回答里说明"证据不足"，也不能编造。
本节点把已有证据原样列出，让人工可以接手核查 —— 这是"异常处理"能力的落地。
"""

from __future__ import annotations

import time

from langchain_core.messages import AIMessage

from app.graph.nodes._base import record_step
from app.graph.prompts import FALLBACK_TEMPLATE

_REASON_LABELS = {
    "iteration_cap": "Agent 达到最大迭代次数（可能是问题过于宽泛）",
    "no_tool_plan": "未能规划出有效的检索动作",
    "no_evidence": "知识库中没有检索到相关情报",
    "empty_draft": "模型未能生成有效回答",
    "draft_error": "生成回答时发生异常",
    "critic_blocker": "评审判定存在阻断性问题（如引用不存在或结论无支撑），已拒绝作答",
    "critic_revise": "评审要求修订后仍未达到可发布标准",
    "revision_exhausted": "评审多轮修订后仍未通过，已停止自动作答",
    "no_cve_in_question": "问题中未识别到具体的 CVE 编号",
    "embedding_disabled": "未启用向量检索，仅使用关键词检索",
    "embedding_unavailable": "向量服务不可用，已降级为关键词检索",
    "qdrant_sparse_failed": "向量库关键词通道异常",
    "qdrant_dense_failed": "向量库语义通道异常",
    "qdrant_empty_use_pg": "向量库无结果，已降级为数据库关键词检索",
    "rerank_invalid_output": "重排模型输出异常，已回退为融合排序",
}

_ADVICE = (
    "建议：① 换用更具体的问法（带上 CVE 编号或产品名）；"
    "② 确认采集流水线已抓取到相关情报（可在「数据概览」页查看源状态）；"
    "③ 若源状态显示降级，请检查该源的连续失败次数。"
)


async def fallback(state: dict, config: dict | None = None) -> dict:
    started = time.perf_counter()
    evidence = list(state.get("evidence") or [])

    raw_reasons = list(state.get("degradation_reasons") or [])
    for err in (state.get("errors") or [])[:3]:
        node = err.get("node") or "?"
        raw_reasons.append(f"{node} 异常：{err.get('message')}")

    if not raw_reasons:
        raw_reasons = ["empty_draft" if evidence else "no_evidence"]

    labelled = [_REASON_LABELS.get(r, r) for r in raw_reasons]

    if evidence:
        lines = []
        for i, ev in enumerate(evidence[:6], start=1):
            lines.append(
                f"{i}. {ev.get('title')} —— {ev.get('source_name')}（{ev.get('doc_type')}）{ev.get('url')}"
            )
        evidence_text = "\n".join(lines)
    else:
        evidence_text = "（无）"

    answer = FALLBACK_TEMPLATE.format(
        reasons="；".join(labelled),
        count=len(evidence),
        evidence=evidence_text,
        advice=_ADVICE,
    )

    citations = [
        {
            "index": i,
            "chunk_id": ev.get("chunk_id") or "",
            "document_id": ev.get("document_id") or "",
            "title": ev.get("title") or "",
            "url": ev.get("url") or "",
            "source_name": ev.get("source_name") or "",
            "doc_type": ev.get("doc_type") or "other",
            "published_at": ev.get("published_at"),
            "quote": (ev.get("text") or "")[:400],
            "score": float(ev.get("score") or 0),
            "support_type": "background",
        }
        for i, ev in enumerate(evidence[:3], start=1)
    ]

    return {
        "final_answer": answer,
        "citations": citations,
        "confidence": 0.2 if evidence else 0.0,
        "degraded": True,
        "status": "degraded",
        "messages": [AIMessage(content=answer[:2000])],
        "steps": [
            record_step(
                state,
                "fallback",
                f"降级收口：{'; '.join(labelled)[:200]}",
                started,
                degraded=True,
            )
        ],
    }
