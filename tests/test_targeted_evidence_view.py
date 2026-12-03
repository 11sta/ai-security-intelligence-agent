"""Deterministic question-aware selection; no real model, database or raw writes."""

import importlib
from unittest.mock import AsyncMock

from app.graph.evidence_view import (
    MAX_STRUCTURED_FIELD_CHARS,
    evidence_indices,
    evidence_question,
    structured_cve_view,
    structured_field_locations,
)
from app.graph.nodes._base import render_evidence
from app.graph.nodes.critic import critic_agent
from app.graph.nodes.synthesizer import synthesizer
from app.schemas import Citation
from tests.test_cve_consumer_fields import evidence


def chunks():
    return [{"chunk_id": f"c-{i}", "document_id": f"d-{i}", "text": "unrelated"} for i in range(12)]


def test_neutral_question_preserves_original_first_ten_without_mutation():
    items = chunks()
    assert evidence_indices(items) == list(range(1, 11))
    assert evidence_indices(items, "无匹配问题") == list(range(1, 11))
    assert items[11]["chunk_id"] == "c-11"


def test_target_cve_after_first_ten_is_visible_under_original_number():
    items = chunks()
    items[11] = evidence(patch_available=True)
    selected = evidence_indices(items, "CVE-2025-32434 补丁状态？")
    assert 12 in selected and len(selected) == 10 and 10 not in selected
    text = render_evidence(items, limit=10, question="CVE-2025-32434 补丁状态？")
    assert "[12] 类型：CVE 结构化记录" in text
    assert "另有 2 条证据未展示" in text


def test_requested_kev_group_precedes_large_nonrequested_description():
    item = evidence()
    item["structured_fields"] = {
        "description": "x" * 7950,
        "kev_listed": False,
        "kev_checked_at": "2026-01-01T00:00:00+00:00",
    }
    neutral, _, _ = structured_cve_view(item)
    assert "description" in neutral and "kev_listed" not in neutral
    shown, omitted, text = structured_cve_view(item, "KEV 是否列入目录？")
    assert shown["kev_listed"] is False and shown["kev_checked_at"] == "2026-01-01T00:00:00+00:00"
    assert len(text) <= MAX_STRUCTURED_FIELD_CHARS
    assert "description" in omitted


def test_large_version_list_locates_whole_entries_and_original_indices():
    versions = [f"other-{i}: " + "v" * 100 for i in range(200)]
    target = 'widget99: {"version":"2.6.0","status":"affected"}'
    versions[150] = target
    item = evidence(affected_versions=versions)
    question = "widget99 受影响版本是什么？"
    shown, omitted, text = structured_cve_view(item, question)
    assert shown["affected_versions"] == [target]
    assert "affected_versions" in omitted  # Partial is explicit; not the whole list.
    assert structured_field_locations(item, question)["affected_versions"] == [
        "/structured_fields/affected_versions/150"
    ]
    assert len(text) <= MAX_STRUCTURED_FIELD_CHARS
    assert item["structured_fields"]["affected_versions"] == versions


def test_nonmatching_or_out_of_scan_budget_entry_is_not_fabricated():
    versions = ["other: " + "x" * 20] * 2001 + ["widget99: 2.6.0"]
    item = evidence(affected_versions=versions)
    shown, omitted, _ = structured_cve_view(item, "widget99 受影响版本？")
    assert "affected_versions" not in shown and "affected_versions" in omitted
    assert "前2000项" in render_evidence([item], question="widget99 受影响版本？")


async def test_critic_and_synthesizer_accept_selected_original_id_and_reject_hidden_id(monkeypatch):
    module = importlib.import_module("app.graph.nodes.critic")
    monkeypatch.setattr(module, "_llm_review", AsyncMock(return_value=([], 1.0, 1.0, "approve", None)))
    items = chunks()
    items[11] = evidence(patch_available=True)
    state = {
        "question": "CVE-2025-32434 补丁状态？",
        "evidence": items,
        "draft_answer": "结构化记录显示存在补丁标志 [12]。",
    }
    assert (await critic_agent(state))["critic_verdict"]["verdict"] == "approve"
    result = await synthesizer(state)
    citation = Citation(**result["citations"][0])
    assert citation.record_id == "CVE-2025-32434" and "[1]" in result["final_answer"]
    assert citation.structured_fields["patch_available"] is True
    hidden = {**state, "draft_answer": "没有展示的事实 [10]。"}
    assert (await critic_agent(hidden))["critic_verdict"]["verdict"] == "reject"
    assert not (await synthesizer(hidden))["citations"]


async def test_list_location_and_subset_survive_final_citation():
    target = "widget99: 2.6.0"
    item = evidence(affected_versions=["x" * 100] * 120 + [target])
    state = {
        "question": "widget99 受影响版本？",
        "evidence": [item],
        "draft_answer": "结构化记录的定位条目列出 widget99: 2.6.0 [1]。",
    }
    result = await synthesizer(state)
    citation = Citation(**result["citations"][0])
    assert citation.structured_fields["affected_versions"] == [target]
    assert citation.structured_field_locations["affected_versions"] == [
        "/structured_fields/affected_versions/120"
    ]
    assert "affected_versions" in citation.omitted_structured_fields


def test_all_stages_use_same_standalone_question():
    assert evidence_question({"question": "它呢", "standalone_question": "widget99 受影响版本？"}) == (
        "widget99 受影响版本？"
    )
