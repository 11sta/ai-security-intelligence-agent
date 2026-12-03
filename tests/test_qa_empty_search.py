"""F-3 回归：索引/证据为空时 qa_agent 快速降级，不陷入「检索空→再规划」递归。

缺陷背景：qa_agent 的 need_search 曾用 ``not evidence`` 判定，当知识库无结果时
evidence 恒空，LLM 每次换个 query 措辞就绕过 ``query in already`` 的防重复，
形成 qa→tool→qa 直连循环（不经过 supervisor，迭代熔断失效），最终撞
LangGraph recursion_limit 抛 GraphRecursionError 或超时。

修复后：检索已做过一轮（search_queries 非空）但证据仍空 → 直接 fallback。
"""

from __future__ import annotations

from types import SimpleNamespace

from app.graph.nodes import qa as qa_module
from app.graph.routing import route_after_qa, route_after_tools


def _empty_state(**changes) -> dict:
    return {
        "question": "Ollama 有哪些高危漏洞？",
        "evidence": [],
        "search_queries": [],
        "critic_verdict": None,
        "revision_round": 0,
        **changes,
    }


async def test_qa_agent_falls_back_after_empty_search() -> None:
    """已检索过一轮但无证据 → 直接 fallback，不再重新规划检索（核心修复）。"""
    state = _empty_state(search_queries=["Ollama 高危漏洞"])
    result = await qa_module.qa_agent(state)
    assert result.get("next_agent") == "fallback"
    assert "no_evidence" in result.get("degradation_reasons", [])
    # 不触发任何工具规划（没有 pending_tool_calls 回灌）
    assert not result.get("pending_tool_calls")


async def test_qa_agent_first_round_still_plans_search(monkeypatch) -> None:
    """首轮（尚未检索过）证据为空 → 仍应规划检索。"""

    async def fake_chat_json(messages, fallback=None):
        return {"tool_calls": [{"name": "hybrid_search", "arguments": {"query": "Ollama 高危漏洞"}}]}, None

    monkeypatch.setattr(qa_module, "get_llm", lambda: SimpleNamespace(chat_json=fake_chat_json))
    result = await qa_module.qa_agent(_empty_state())
    assert result.get("pending_tool_calls"), "首轮应规划检索"
    assert result.get("last_agent") == "qa_agent"
    assert result.get("search_queries") == ["Ollama 高危漏洞"]


async def test_qa_agent_revision_still_researches(monkeypatch) -> None:
    """critic revise 轮（有证据）→ 仍应重新检索补充证据。"""

    async def fake_chat_json(messages, fallback=None):
        return {"tool_calls": [{"name": "hybrid_search", "arguments": {"query": "补充检索"}}]}, None

    monkeypatch.setattr(qa_module, "get_llm", lambda: SimpleNamespace(chat_json=fake_chat_json))
    state = _empty_state(
        evidence=[{"chunk_id": "c1", "text": "x"}],
        search_queries=["旧查询"],
        critic_verdict={"verdict": "revise"},
        revision_round=1,
    )
    result = await qa_module.qa_agent(state)
    assert result.get("pending_tool_calls"), "修订轮应重新检索"


def test_route_after_qa_iteration_cap_forces_fallback() -> None:
    """qa→tool 直连循环也要受全局迭代熔断约束（防御加固）。"""
    state = {"steps": [{}] * 30, "draft_answer": "有草稿", "pending_tool_calls": []}
    assert route_after_qa(state) == "fallback"


def test_route_after_tools_iteration_cap_forces_fallback() -> None:
    """tool→agent 回灌也要受全局迭代熔断约束（防御加固）。"""
    state = {"steps": [{}] * 30, "last_agent": "qa_agent"}
    assert route_after_tools(state) == "fallback"
