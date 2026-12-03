"""图的冒烟测试：验证装配正确、节点齐全、能导出 Mermaid。"""

from __future__ import annotations

from app.graph import build_graph, graph_mermaid
from app.tools import all_tools, tool_metadata

EXPECTED_NODES = {
    "supervisor",
    "monitor_agent",
    "enrichment_agent",
    "qa_agent",
    "critic_agent",
    "tool_executor",
    "synthesizer",
    "fallback",
    "finalize",
}


def test_graph_compiles_with_all_nodes() -> None:
    graph = build_graph()
    assert graph is not None
    mermaid = graph.get_graph().draw_mermaid()
    for node in EXPECTED_NODES:
        assert node in mermaid, f"图中缺少节点 {node}"


def test_graph_mermaid_helper_works() -> None:
    assert "supervisor" in graph_mermaid()


def test_tools_are_registered_with_metadata() -> None:
    names = {t.name for t in all_tools()}
    for required in (
        "hybrid_search",
        "keyword_search",
        "ai_security_search",
        "code_search",
        "cve_lookup",
        "list_ai_security_cves",
        "recent_attack_chains",
        "corpus_status",
        "assess_impact",
        "build_attack_chain",
        "compare_cves",
    ):
        assert required in names, f"缺少工具 {required}"


def test_every_tool_has_handler_and_timeout() -> None:
    for spec in all_tools():
        assert spec.handler is not None, f"{spec.name} 未绑定实现"
        assert spec.timeout > 0, f"{spec.name} 未设置超时"
        assert spec.description, f"{spec.name} 缺少描述"


def test_fallback_targets_exist() -> None:
    names = {t.name for t in all_tools()}
    for spec in all_tools():
        for fb in spec.fallbacks:
            assert fb in names, f"{spec.name} 的降级目标 {fb} 未注册"


def test_tool_metadata_is_serializable() -> None:
    import json

    json.dumps(tool_metadata(), ensure_ascii=False)
