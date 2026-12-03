"""Bounded C read-to-citation contract: synthetic input, no DB or model calls."""

import importlib
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.graph.evidence_view import MAX_STRUCTURED_FIELD_CHARS, structured_cve_view
from app.graph.nodes._base import render_evidence
from app.graph.nodes.critic import critic_agent
from app.graph.nodes.synthesizer import synthesizer
from app.graph.nodes.tools import _structured_cve_evidence
from app.repo.cves import _cve_out
from app.schemas import Citation
from tests.test_cve_readout import STAMP, row
from tests.test_structured_cve_evidence import source_document, structured_result


def evidence(**changes):
    result = structured_result(sources=[source_document()])
    result["cve"].update(changes)
    item = _structured_cve_evidence(result)
    assert item is not None
    return item


@pytest.mark.parametrize("value", [None, False, True])
def test_patch_readout_preserves_unknown_and_boolean_values(value):
    assert _cve_out(row(patch_available=value)).patch_available is value


@pytest.mark.parametrize("listed", [False, True])
def test_kev_requires_check_time_and_preserves_catalog_nonmembership(listed):
    assert "kev_listed" not in evidence(kev_listed=listed)["structured_fields"]
    fields = evidence(kev_listed=listed, kev_checked_at=STAMP)["structured_fields"]
    assert fields["kev_listed"] is listed and fields["kev_checked_at"] == STAMP


@pytest.mark.parametrize("missing", [None, "epss_score_date", "epss_model_version", "epss_checked_at"])
def test_epss_zero_requires_scope_date_model_and_check_anchor(missing):
    values = dict(
        epss_score=0.0,
        epss_percentile=0.0,
        epss_score_date="2026-01-01",
        epss_model_version="synthetic-v1",
        epss_checked_at=STAMP,
    )
    if missing:
        values[missing] = None
    fields = evidence(**values)["structured_fields"]
    if missing:
        assert not any(key.startswith("epss_") for key in fields)
    else:
        assert fields["epss_score"] == 0.0 and fields["epss_model_version"] == "synthetic-v1"


async def test_extended_fields_survive_repository_evidence_prompt_and_citation():
    cve = _cve_out(row(patch_available=True)).model_dump()
    item = _structured_cve_evidence({"found": True, "cve": cve, "source_documents": [source_document()]})
    assert item is not None
    rendered = render_evidence([item])
    for key in ("cpe_matches", "patch_available", "kev_listed", "kev_checked_at", "vendors", "products"):
        assert key in item["structured_fields"] and key in rendered
    result = await synthesizer({"draft_answer": "结构化记录显示存在补丁标志 [1]。", "evidence": [item]})
    citation = Citation(**result["citations"][0])
    assert citation.structured_fields == item["structured_fields"]
    assert citation.chunk_id is None and citation.source_documents


async def test_large_field_is_accounted_for_without_hiding_following_fields_or_overstating_citation():
    item = evidence(description="L" * 12000, affected_versions=["v" * 12000], patch_available=True)
    shown, omitted, text = structured_cve_view(item)
    assert len(text) <= MAX_STRUCTURED_FIELD_CHARS
    assert set(omitted) == {"description", "affected_versions"}
    assert shown["patch_available"] is True and shown["fixed_versions"]
    rendered = render_evidence([item])
    assert "description" in rendered and "因预算未展示字段" in rendered
    assert "未提供逐字段来源映射" in rendered
    result = await synthesizer({"draft_answer": "结构化记录显示存在补丁标志 [1]。", "evidence": [item]})
    citation = Citation(**result["citations"][0])
    assert citation.structured_fields == shown
    assert citation.omitted_structured_fields == omitted
    assert "description" not in citation.structured_fields


def test_kev_values_are_not_shown_without_their_anchor_when_budget_is_exhausted():
    item = evidence(kev_listed=False, kev_checked_at="D" * 12000)
    shown, omitted, _ = structured_cve_view(item)
    assert "kev_listed" not in shown and "kev_checked_at" not in shown
    assert {"kev_listed", "kev_checked_at"} <= set(omitted)


async def test_qa_and_critic_receive_identical_structured_view(monkeypatch):
    qa = importlib.import_module("app.graph.nodes.qa")
    critic = importlib.import_module("app.graph.nodes.critic")
    model = SimpleNamespace(
        chat=AsyncMock(return_value=SimpleNamespace(text="结构化记录显示补丁标志 [1]。")),
        chat_json=AsyncMock(
            return_value=(
                {"verdict": "approve", "issues": [], "coverage_score": 1.0, "faithfulness_score": 1.0},
                None,
            )
        ),
    )
    monkeypatch.setattr(qa, "get_llm", lambda: model)
    monkeypatch.setattr(critic, "get_llm", lambda: model)
    item = evidence(description="x" * 10000, patch_available=True)
    state = {"question": "补丁状态？", "evidence": [item]}
    draft = await qa._draft(state)
    await critic_agent({**state, "draft_answer": draft})
    rendered = render_evidence([item], limit=10, question=state["question"])
    assert rendered in model.chat.call_args.args[0][0]["content"]
    assert rendered in model.chat_json.call_args.args[0][1]["content"]


async def test_unshown_evidence_cannot_be_approved_or_finalized_as_a_citation(monkeypatch):
    critic = importlib.import_module("app.graph.nodes.critic")
    monkeypatch.setattr(critic, "_llm_review", AsyncMock(return_value=([], 1.0, 1.0, "approve", None)))
    items = [{"chunk_id": str(i), "document_id": str(i), "text": "synthetic"} for i in range(12)]
    state = {"draft_answer": "未展示的事实 [11]。", "evidence": items}
    assert "另有 2 条证据未展示" in render_evidence(items, limit=10)
    assert (await critic_agent(state))["critic_verdict"]["verdict"] == "reject"
    assert not (await synthesizer(state))["citations"]
    assert "[11]" not in (await synthesizer({**state, "draft_answer": "[11]"}))["final_answer"]
