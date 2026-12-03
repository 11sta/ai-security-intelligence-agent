"""IntelState —— LangGraph 图状态。

字段设计原则：
  - 只有需要跨节点累积的才用 reducer（operator.add / dedup_by / merge_max）
  - 其余用"最后写入生效"，避免 reducer 语义带来的隐蔽 bug
  - 不存任何不可序列化对象（DB session / HTTP client / LLM 实例）
"""

from __future__ import annotations

import operator
import time
from typing import Annotated, Any, TypedDict

from langchain_core.messages import AnyMessage
from langgraph.graph.message import add_messages

# ---------------------------------------------------------------- reducers


def merge_max(left: dict[str, int] | None, right: dict[str, int] | None) -> dict[str, int]:
    """重试计数：按 key 取较大值（节点重放时不会把计数清零）。"""
    out = dict(left or {})
    for k, v in (right or {}).items():
        out[k] = max(int(out.get(k, 0)), int(v))
    return out


def merge_dict(left: dict | None, right: dict | None) -> dict:
    """浅合并，右值覆盖（用于 markers 这类标志位字典）。"""
    out = dict(left or {})
    out.update(right or {})
    return out


def dedup_by(*keys: str):
    """按指定键去重追加；无 keys 时按值去重（用于字符串列表）。

    dict 冲突时保留 score 更高的那条（证据/攻击链场景需要的语义）。
    """

    def reducer(left: list | None, right: list | None) -> list:
        base = list(left or [])
        incoming = right if isinstance(right, list) else [right]

        if not keys:
            for item in incoming:
                if item not in base:
                    base.append(item)
            return base

        ordered: dict[tuple, Any] = {}
        for item in base:
            if isinstance(item, dict):
                ordered[tuple(item.get(k) for k in keys)] = item
        for item in incoming:
            if not isinstance(item, dict):
                continue
            key = tuple(item.get(k) for k in keys)
            old = ordered.get(key)
            if old is None:
                ordered[key] = item
            else:
                try:
                    if float(item.get("score") or 0) > float(old.get("score") or 0):
                        ordered[key] = item
                except (TypeError, ValueError):
                    ordered[key] = item
        return list(ordered.values())

    return reducer


def dedup_evidence(left: list[dict] | None, right: list[dict] | None) -> list[dict]:
    """Deduplicate chunks and structured records without conflating their IDs."""
    ordered: dict[str, dict] = {}
    for item in [*(left or []), *(right or [])]:
        if not isinstance(item, dict):
            continue
        key = str(item.get("evidence_id") or item.get("chunk_id") or "").strip()
        if not key:
            continue
        old = ordered.get(key)
        if old is None:
            ordered[key] = item
            continue
        try:
            if float(item.get("score") or 0) > float(old.get("score") or 0):
                ordered[key] = item
        except (TypeError, ValueError):
            ordered[key] = item
    return list(ordered.values())


# ---------------------------------------------------------------- State


class IntelState(TypedDict, total=False):
    # ── 上下文 ──
    run_id: str
    thread_id: str
    started_ts: float
    question: str
    standalone_question: str
    messages: Annotated[list[AnyMessage], add_messages]
    top_k: int
    doc_types: list[str] | None
    ai_security_only: bool

    # ── 编排 ──
    intent: str  # monitor | enrich | qa | mixed | unknown
    plan: list[dict]  # [{step_id, agent, objective, status}]
    step_index: int
    next_agent: str | None

    # ── 检索与证据 ──
    retrieval_mode: str
    evidence: Annotated[list[dict], dedup_evidence]
    search_queries: Annotated[list[str], dedup_by()]
    retrieval_stats: dict | None

    # ── 生成与评审 ──
    draft_answer: str | None
    final_answer: str | None
    citations: list[dict]
    critic_verdict: dict | None
    review_history: Annotated[list[dict], operator.add]
    revision_round: int
    confidence: float
    suggested_followups: list[str]

    # ── 富化 ──
    enrichment: dict | None
    attack_chains: Annotated[list[dict], dedup_by("id")]

    # ── 工具执行 ──
    pending_tool_calls: list[dict]
    last_agent: str | None
    tool_calls: Annotated[list[dict], operator.add]
    # 节点往返标志位：agent 用它区分"刚规划完工具"与"工具结果已回灌"
    markers: Annotated[dict, merge_dict]

    # ── 韧性 ──
    retry_counts: Annotated[dict[str, int], merge_max]
    degraded: bool
    degradation_reasons: Annotated[list[str], dedup_by()]
    errors: Annotated[list[dict], operator.add]
    steps: Annotated[list[dict], operator.add]

    # ── 输出 ──
    status: str
    latency_ms: int


def initial_state(
    *,
    run_id: str,
    thread_id: str,
    question: str,
    top_k: int = 8,
    doc_types: list[str] | None = None,
    ai_security_only: bool = False,
) -> IntelState:
    """构造一次运行的初始状态。"""
    return IntelState(
        run_id=run_id,
        thread_id=thread_id,
        started_ts=time.time(),
        question=question,
        standalone_question=question,
        top_k=top_k,
        doc_types=doc_types,
        ai_security_only=ai_security_only,
        intent="unknown",
        plan=[],
        step_index=0,
        next_agent=None,
        retrieval_mode="hybrid",
        evidence=[],
        search_queries=[],
        retrieval_stats=None,
        draft_answer=None,
        final_answer=None,
        citations=[],
        critic_verdict=None,
        review_history=[],
        revision_round=0,
        confidence=0.0,
        suggested_followups=[],
        enrichment=None,
        attack_chains=[],
        pending_tool_calls=[],
        last_agent=None,
        tool_calls=[],
        markers={},
        retry_counts={},
        degraded=False,
        degradation_reasons=[],
        errors=[],
        steps=[],
        status="running",
        latency_ms=0,
    )
