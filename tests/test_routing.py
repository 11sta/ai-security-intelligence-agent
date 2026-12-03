"""路由与状态 reducer 的单元测试 —— 对应 docs/GRAPH.md §4.3 的判定表。"""

from __future__ import annotations

from app.graph.routing import (
    route_after_critic,
    route_after_qa,
    route_after_supervisor,
    route_after_tools,
)
from app.graph.state import dedup_by, merge_max

QA_STEP = [{"step_id": "s1", "agent": "qa_agent", "objective": "回答", "status": "pending"}]
MIXED_STEPS = [
    {"step_id": "s1", "agent": "monitor_agent", "objective": "采集", "status": "pending"},
    {"step_id": "s2", "agent": "qa_agent", "objective": "回答", "status": "pending"},
]


# ---------------------------------------------------------------- reducer


def test_merge_max_keeps_larger_value() -> None:
    assert merge_max({"a": 1}, {"a": 3, "b": 2}) == {"a": 3, "b": 2}
    assert merge_max(None, {"x": 1}) == {"x": 1}


def test_dedup_by_keeps_higher_score() -> None:
    reducer = dedup_by("chunk_id")
    left = [{"chunk_id": "c1", "score": 0.5, "text": "旧"}]
    right = [{"chunk_id": "c1", "score": 0.9, "text": "新"}]
    result = reducer(left, right)
    assert len(result) == 1
    assert result[0]["text"] == "新"


def test_dedup_by_scalars() -> None:
    reducer = dedup_by()
    assert reducer(["a"], ["a", "b"]) == ["a", "b"]


# ---------------------------------------------------------------- routing


def test_empty_question_goes_to_fallback() -> None:
    plan = [{"agent": "qa_agent", "objective": "x"}]
    assert route_after_supervisor({"plan": plan, "step_index": 0, "steps": []}) == "qa_agent"


def test_supervisor_plan_exhausted_with_draft_goes_to_synthesizer() -> None:
    state = {"plan": QA_STEP, "step_index": 1, "draft_answer": "答案", "steps": []}
    assert route_after_supervisor(state) == "synthesizer"


def test_supervisor_plan_exhausted_without_draft_goes_to_fallback() -> None:
    state = {"plan": QA_STEP, "step_index": 1, "steps": []}
    assert route_after_supervisor(state) == "fallback"


def test_supervisor_iteration_cap_forces_fallback() -> None:
    state = {"plan": MIXED_STEPS, "step_index": 0, "steps": [{}] * 30}
    assert route_after_supervisor(state) == "fallback"


def test_supervisor_routes_to_current_step_agent() -> None:
    state = {"plan": MIXED_STEPS, "step_index": 1, "steps": []}
    assert route_after_supervisor(state) == "qa_agent"


def test_supervisor_skips_agent_that_keeps_failing() -> None:
    state = {
        "plan": QA_STEP,
        "step_index": 0,
        "steps": [],
        "retry_counts": {"qa_agent": 3},
    }
    assert route_after_supervisor(state) == "fallback"


def test_supervisor_returns_to_last_agent_when_tools_pending() -> None:
    state = {
        "plan": QA_STEP,
        "step_index": 0,
        "steps": [],
        "pending_tool_calls": [{"name": "hybrid_search"}],
        "last_agent": "qa_agent",
    }
    assert route_after_supervisor(state) == "qa_agent"


def test_qa_with_tools_goes_to_tool_executor() -> None:
    state = {"pending_tool_calls": [{"name": "hybrid_search"}], "last_agent": "qa_agent"}
    assert route_after_qa(state) == "tool_executor"


def test_qa_with_draft_goes_to_critic() -> None:
    state = {"draft_answer": "草稿 [1]"}
    assert route_after_qa(state) == "critic_agent"


def test_qa_without_draft_goes_to_fallback() -> None:
    assert route_after_qa({}) == "fallback"


def test_critic_approve_goes_to_synthesizer() -> None:
    state = {"critic_verdict": {"verdict": "approve", "issues": []}, "revision_round": 1}
    assert route_after_critic(state) == "synthesizer"


def test_critic_revise_first_round_returns_to_qa() -> None:
    state = {
        "critic_verdict": {"verdict": "revise", "issues": [{"severity": "major"}]},
        "revision_round": 1,
    }
    assert route_after_critic(state) == "qa_agent"


def test_critic_revise_over_limit_goes_to_fallback() -> None:
    state = {
        "critic_verdict": {"verdict": "revise", "issues": [{"severity": "major"}]},
        "revision_round": 2,
    }
    assert route_after_critic(state) == "fallback"


def test_critic_blocker_immediately_falls_back() -> None:
    state = {
        "critic_verdict": {"verdict": "revise", "issues": [{"severity": "blocker"}]},
        "revision_round": 1,
    }
    assert route_after_critic(state) == "fallback"


def test_critic_missing_verdict_falls_back() -> None:
    assert route_after_critic({}) == "fallback"


def test_tools_return_to_last_agent() -> None:
    assert route_after_tools({"last_agent": "enrichment_agent"}) == "enrichment_agent"


def test_tools_default_to_supervisor() -> None:
    assert route_after_tools({}) == "supervisor"
