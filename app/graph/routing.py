"""条件边路由 —— 全部判定逻辑集中在这里，便于单测与讲解。"""

from __future__ import annotations

import re

from app.config import settings

VALID_AGENTS = {"monitor_agent", "enrichment_agent", "qa_agent"}
MAX_AGENT_RETRY = 3

_CITE_RE = re.compile(r"\[\d+\]")


def _critic_skippable(state: dict) -> bool:
    """草稿带引用且有证据支撑时，允许跳过 Critic 评审（AGENT_CRITIC_SKIP_WHEN_CITED）。"""
    if not settings.agent_critic_skip_when_cited or state.get("degraded"):
        return False
    return bool(state.get("evidence")) and bool(_CITE_RE.search(state.get("draft_answer") or ""))


def _iteration(state: dict) -> int:
    """用 steps 长度作为全局迭代计数（无需额外 reducer）。"""
    return len(state.get("steps") or [])


def route_after_supervisor(state: dict) -> str:
    if _iteration(state) >= settings.agent_max_iterations:
        return "fallback"
    if state.get("pending_tool_calls"):
        return state.get("last_agent") or "fallback"

    plan = state.get("plan") or []
    idx = int(state.get("step_index") or 0)

    if idx >= len(plan):
        return "synthesizer" if (state.get("draft_answer") or state.get("evidence")) else "fallback"

    agent = (plan[idx] or {}).get("agent")
    if agent not in VALID_AGENTS:
        return "fallback"
    if int((state.get("retry_counts") or {}).get(agent, 0)) >= MAX_AGENT_RETRY:
        return "fallback"
    return agent


def _after_agent(state: dict, finished: str) -> str:
    if _iteration(state) >= settings.agent_max_iterations:
        return "fallback"
    if state.get("next_agent") == "fallback":
        return "fallback"
    if state.get("pending_tool_calls"):
        return "tool_executor"
    if finished == "qa_agent":
        if not state.get("draft_answer"):
            return "fallback"
        return "synthesizer" if _critic_skippable(state) else "critic_agent"
    return "supervisor"


def route_after_monitor(state: dict) -> str:
    return _after_agent(state, "monitor_agent")


def route_after_enrichment(state: dict) -> str:
    return _after_agent(state, "enrichment_agent")


def route_after_qa(state: dict) -> str:
    return _after_agent(state, "qa_agent")


def route_after_critic(state: dict) -> str:
    verdict = state.get("critic_verdict") or {}
    if not verdict:
        return "fallback"

    issues = verdict.get("issues") or []
    blockers = [i for i in issues if (i or {}).get("severity") == "blocker"]
    majors = [i for i in issues if (i or {}).get("severity") == "major"]
    round_ = int(state.get("revision_round") or 0)

    if blockers or verdict.get("verdict") == "reject":
        return "fallback"
    if verdict.get("verdict") == "approve" and not majors:
        return "synthesizer"
    if round_ > settings.agent_max_revise:
        return "fallback"
    return "qa_agent"


def route_after_tools(state: dict) -> str:
    if _iteration(state) >= settings.agent_max_iterations:
        return "fallback"
    if state.get("next_agent") == "fallback":
        return "fallback"
    return state.get("last_agent") or "supervisor"
