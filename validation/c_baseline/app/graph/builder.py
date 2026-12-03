"""图装配：Supervisor 星型 + Critic 反馈边。

拓扑：
    START → supervisor
    supervisor → {monitor_agent | enrichment_agent | qa_agent | synthesizer | fallback}
    {monitor, enrichment, qa} → tool_executor（有工具调用时）
    monitor / enrichment → supervisor（完成后回中枢）
    qa_agent → critic_agent
    tool_executor → 回到 last_agent
    critic_agent → {qa_agent（修订）| synthesizer | fallback}
    synthesizer / fallback → finalize → END
"""

from __future__ import annotations

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph

from app.graph.nodes import (
    critic_agent,
    enrichment_agent,
    fallback,
    finalize,
    monitor_agent,
    qa_agent,
    supervisor,
    synthesizer,
    tool_executor,
)
from app.graph.routing import (
    route_after_critic,
    route_after_enrichment,
    route_after_monitor,
    route_after_qa,
    route_after_supervisor,
    route_after_tools,
)
from app.graph.state import IntelState

AGENT_NODES = ("monitor_agent", "enrichment_agent", "qa_agent")


def build_graph(checkpointer=None):
    builder = StateGraph(IntelState)

    builder.add_node("supervisor", supervisor)
    builder.add_node("monitor_agent", monitor_agent)
    builder.add_node("enrichment_agent", enrichment_agent)
    builder.add_node("qa_agent", qa_agent)
    builder.add_node("critic_agent", critic_agent)
    builder.add_node("tool_executor", tool_executor)
    builder.add_node("synthesizer", synthesizer)
    builder.add_node("fallback", fallback)
    builder.add_node("finalize", finalize)

    builder.add_edge(START, "supervisor")

    builder.add_conditional_edges(
        "supervisor",
        route_after_supervisor,
        {
            "monitor_agent": "monitor_agent",
            "enrichment_agent": "enrichment_agent",
            "qa_agent": "qa_agent",
            "synthesizer": "synthesizer",
            "fallback": "fallback",
        },
    )

    agent_routes = {
        "tool_executor": "tool_executor",
        "supervisor": "supervisor",
        "critic_agent": "critic_agent",
        "fallback": "fallback",
    }
    builder.add_conditional_edges("monitor_agent", route_after_monitor, agent_routes)
    builder.add_conditional_edges("enrichment_agent", route_after_enrichment, agent_routes)
    builder.add_conditional_edges("qa_agent", route_after_qa, agent_routes)

    builder.add_conditional_edges(
        "tool_executor",
        route_after_tools,
        {
            "monitor_agent": "monitor_agent",
            "enrichment_agent": "enrichment_agent",
            "qa_agent": "qa_agent",
            "supervisor": "supervisor",
            "fallback": "fallback",
        },
    )

    builder.add_conditional_edges(
        "critic_agent",
        route_after_critic,
        {"qa_agent": "qa_agent", "synthesizer": "synthesizer", "fallback": "fallback"},
    )

    builder.add_edge("synthesizer", "finalize")
    builder.add_edge("fallback", "finalize")
    builder.add_edge("finalize", END)

    return builder.compile(
        checkpointer=checkpointer or MemorySaver(),
        name="aisi-intel-agent",
    )


def graph_mermaid() -> str:
    """导出 Mermaid 图（技术报告里直接用）。"""
    try:
        return build_graph().get_graph().draw_mermaid()
    except Exception as exc:  # noqa: BLE001
        return f"// 生成失败: {exc}"


__all__ = ["build_graph", "graph_mermaid", "AGENT_NODES"]
