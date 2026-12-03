"""QAAgent 节点：规划检索 → 生成带引用的草稿。

两阶段设计（比一次性 ReAct 更可控、更好调试）：
  阶段一：无证据 或 需要修订 → 让 LLM 输出结构化工具调用计划
  阶段二：已有证据 → 基于证据写草稿，每条事实挂 [编号] 引用
"""

from __future__ import annotations

import re
import time

from app.config import settings
from app.graph.evidence_view import QA_EVIDENCE_LIMIT, evidence_question
from app.graph.nodes._base import dedup_calls, error_record, record_step, render_evidence
from app.graph.prompts import QA_DRAFT_SYSTEM, QA_PLAN_SYSTEM
from app.llm import LLMError, get_llm
from app.logging import logger
from app.tools import get_tool, tool_catalog

MAX_TOOL_CALLS = 3


async def _plan_calls(state: dict) -> list[dict]:
    question = state.get("standalone_question") or state.get("question") or ""
    original_question = state.get("question") or question
    already = set(state.get("search_queries") or [])

    system = QA_PLAN_SYSTEM.replace("{tool_catalog}", tool_catalog())
    data: dict = {}
    try:
        data, _ = await get_llm().chat_json(
            [
                {"role": "system", "content": system},
                {
                    "role": "user",
                    "content": (
                        f"用户当前原问题：{original_question}\n结合对话后的独立问题（用于检索）：{question}"
                    ),
                },
            ],
            fallback={},
        )
    except LLMError as exc:
        # LLM 不可用 → 用确定性兜底：直接做一次混合检索
        logger.warning(f"工具规划失败，使用默认检索: {exc}")
        return [{"name": "hybrid_search", "arguments": {"query": question, "top_k": state.get("top_k", 8)}}]

    raw = data.get("tool_calls")
    if not isinstance(raw, list):
        return [{"name": "hybrid_search", "arguments": {"query": question, "top_k": state.get("top_k", 8)}}]

    calls: list[dict] = []
    for item in raw[: MAX_TOOL_CALLS * 2]:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        spec = get_tool(name)
        if not spec:
            logger.debug(f"忽略未注册工具: {name}")
            continue
        candidate_args = item.get("arguments")
        raw_args = candidate_args if isinstance(candidate_args, dict) else {}
        # 只保留该工具声明的参数，避免上游乱传导致 TypeError
        args = {k: v for k, v in raw_args.items() if k in spec.args}
        query = args.get("query")
        if isinstance(query, str) and query in already:
            continue  # 避免重复检索导致死循环
        if hasattr(args.get("top_k"), "__int__"):
            args["top_k"] = int(args["top_k"])
        calls.append({"name": name, "arguments": args})
        if len(calls) >= MAX_TOOL_CALLS:
            break

    if not calls:
        return []
    return dedup_calls(calls)


async def _draft(state: dict, revision_issues: list[dict] | None = None) -> str:
    evidence = state.get("evidence") or []
    question = state.get("question") or ""
    standalone = state.get("standalone_question") or question
    system = QA_DRAFT_SYSTEM.replace(
        "{evidence}", render_evidence(evidence, limit=QA_EVIDENCE_LIMIT, question=evidence_question(state))
    )

    user = f"用户原问题：{question}"
    if standalone != question:
        user += f"\n结合已有对话后的独立问题：{standalone}"
        user += "\n请以原问题为准，仅用独立问题补全指代，不得改变原问题意图。"
    if revision_issues:
        issue_text = "\n".join(f"- [{i.get('severity')}] {i.get('message')}" for i in revision_issues[:6])
        user += f"\n\n上一版草稿被核查出以下问题，请修正后重新作答：\n{issue_text}"

    try:
        result = await get_llm().chat(
            [{"role": "system", "content": system}, {"role": "user", "content": user}],
            temperature=0.1,
        )
        return result.text.strip()
    except LLMError as exc:
        logger.error(f"草稿生成失败: {exc}")
        return ""


async def qa_agent(state: dict, config: dict | None = None) -> dict:
    started = time.perf_counter()

    # 工具结果尚未回灌，等待 tool_executor 执行
    if state.get("pending_tool_calls"):
        return {}

    evidence = list(state.get("evidence") or [])
    critic = state.get("critic_verdict") or {}
    round_ = int(state.get("revision_round") or 0)
    is_revision = critic.get("verdict") == "revise"
    # 检索已做过一轮（search_queries 非空）但证据仍为空时，不再重新规划检索：
    # 否则 LLM 每次换个 query 措辞就会无限「检索空 → 再规划 → 再检索」循环，
    # 该循环不经过 supervisor（qa→tool→qa 直连），迭代熔断失效，最终撞
    # LangGraph recursion_limit 抛 GraphRecursionError 或超时（F-3 缺陷）。
    searched = bool(state.get("search_queries"))
    need_search = (not evidence and not searched) or (is_revision and round_ <= settings.agent_max_revise)

    if need_search:
        calls = await _plan_calls(state)
        if calls:
            queries = [
                str((c.get("arguments") or {}).get("query"))
                for c in calls
                if (c.get("arguments") or {}).get("query")
            ]
            label = "修订检索" if is_revision else "首轮检索"
            return {
                "pending_tool_calls": calls,
                "last_agent": "qa_agent",
                "critic_verdict": None,
                "search_queries": queries,
                "steps": [
                    record_step(
                        state,
                        "qa_agent",
                        f"{label}：规划 {len(calls)} 个工具调用 ({', '.join(c['name'] for c in calls)})",
                        started,
                    )
                ],
            }

        if not evidence:
            return {
                "next_agent": "fallback",
                "degradation_reasons": ["no_tool_plan"],
                "steps": [record_step(state, "qa_agent", "无可用检索计划", started, degraded=True)],
            }

    if not evidence:
        return {
            "next_agent": "fallback",
            "degradation_reasons": ["no_evidence"],
            "steps": [record_step(state, "qa_agent", "检索无结果", started, degraded=True)],
        }

    try:
        draft = await _draft(state, revision_issues=critic.get("issues") if is_revision else None)
    except Exception as exc:  # noqa: BLE001
        return {
            "next_agent": "fallback",
            "degradation_reasons": ["draft_error"],
            "errors": [error_record("qa_agent", exc)],
            "steps": [record_step(state, "qa_agent", f"草稿生成异常: {exc}", started, degraded=True)],
        }

    if not draft:
        return {
            "next_agent": "fallback",
            "degradation_reasons": ["empty_draft"],
            "steps": [record_step(state, "qa_agent", "草稿为空", started, degraded=True)],
        }

    cited = len(set(re.findall(r"\[(\d+)\]", draft)))
    return {
        "draft_answer": draft,
        "critic_verdict": None,
        "step_index": int(state.get("step_index") or 0) + 1,
        "steps": [
            record_step(
                state,
                "qa_agent",
                f"生成草稿 {len(draft)} 字，引用 {cited} 处",
                started,
            )
        ],
    }
