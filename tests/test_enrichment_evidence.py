"""Synthetic I/O-boundary tests: no model calls, SQL writes or live retrieval."""

import copy
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from app.graph.nodes import tools as executor
from app.tools import enrich_tools as tools
from app.tools.enrich_tools import _render_context
from app.tools.registry import ToolSpec

IDENTITY = "CVE-2026-99999"


def detail():
    return {
        "cve": {"cve_id": IDENTITY, "severity": "high"},
        "pocs": [{"id": "poc-1", "title": "Synthetic POC", "url": "https://fixture.invalid/poc"}],
        "papers": [{"id": "paper-1", "title": "Synthetic paper"}],
        "assets": [{"asset_id": "asset-1", "name": "Synthetic asset"}],
    }


def snippet():
    return {
        "id": "chunk-1",
        "document_id": "document-1",
        "title": "Synthetic evidence",
        "url": "https://fixture.invalid/evidence",
        "doc_type": "advisory",
        "text": "Synthetic source fragment for a hypothetical test.",
    }


def test_empty_cve_associations_are_reported_as_unknown_not_nonexistent():
    context = _render_context(
        {
            "cve": {"cve_id": IDENTITY},
            "pocs": [],
            "papers": [],
            "assets": [],
            "attack_chains": [],
        },
        [],
    )

    assert "当前知识库没有可追溯记录" in context
    assert "不代表不存在公开 POC" in context
    assert "不代表不存在受影响资产" in context
    assert "未提供组织资产清单时无法判断实际影响" in context
    assert "不代表不存在相关研究" in context
    assert "不代表不存在攻击路径" in context


def install(monkeypatch, *, evidence=None, response=None):
    gather = AsyncMock(return_value=(detail(), [snippet()] if evidence is None else evidence))
    monkeypatch.setattr(tools, "_gather_context", gather)
    chat = AsyncMock(return_value=(response, SimpleNamespace(model="synthetic-model")))
    llm = Mock(return_value=SimpleNamespace(chat_json=chat))
    monkeypatch.setattr(tools, "get_llm", llm)
    session = Mock(side_effect=AssertionError("unexpected persistence"))
    monkeypatch.setattr(tools, "session_scope", session)
    return gather, llm, chat, session


@pytest.mark.parametrize("name", ["assess_impact", "build_attack_chain", "compare_cves"])
@pytest.mark.parametrize(
    "evidence",
    [
        [],
        [{}],
        [{"id": "chunk-1", "text": "text"}],
        [{"id": "chunk-1", "document_id": "document-1", "text": "  "}],
        [{"id": IDENTITY, "document_id": "document-1", "text": "CVE is not a chunk"}],
    ],
)
async def test_absent_or_untraceable_evidence_refuses_before_model_or_database(monkeypatch, name, evidence):
    _, llm, chat, session = install(monkeypatch, evidence=evidence)
    argument = [IDENTITY, "CVE-2026-88888"] if name == "compare_cves" else IDENTITY
    result = await getattr(tools, name)(argument)
    assert result["status"] == "insufficient_evidence" and result["error"]
    assert "chain" not in result and "assessment" not in result and "comparison" not in result
    llm.assert_not_called()
    chat.assert_not_awaited()
    session.assert_not_called()


def chain_response(evidence_ids):
    return {
        "title": "Synthetic candidate",
        "summary": "Synthetic hypothesis",
        "severity": "high",
        "confidence": 0.5,
        "steps": [
            {
                "title": "Synthetic step",
                "description": "Synthetic description",
                "technique_id": "T1190",
                "tactic": "initial-access",
                "evidence_ids": evidence_ids,
            }
        ],
    }


@pytest.mark.parametrize(
    "references",
    [
        None,
        [],
        "chunk-1",
        [None],
        [True],
        [IDENTITY],
        ["None"],
        ["asset-1"],
        ["unknown"],
        ["chunk-1", "unknown"],
        ["chunk-1"] * 21,
    ],
)
async def test_invalid_step_reference_never_gets_a_cve_fallback_or_persists(monkeypatch, references):
    response = chain_response(references)
    original = copy.deepcopy(response)
    _, _, chat, session = install(monkeypatch, response=response)
    result = await tools.build_attack_chain(IDENTITY)
    assert result["status"] == "invalid_evidence"
    assert "chain" not in result
    session.assert_not_called()
    chat.assert_awaited_once()
    assert response == original


@pytest.mark.parametrize("steps", [[None], [chain_response(["chunk-1"])["steps"][0]] * 7])
async def test_malformed_or_truncated_step_sets_are_not_silently_partially_accepted(monkeypatch, steps):
    _, _, _, session = install(monkeypatch, response={"steps": steps})
    result = await tools.build_attack_chain(IDENTITY)
    assert result["status"] == "invalid_evidence" and "chain" not in result
    session.assert_not_called()


@pytest.mark.parametrize("reference", ["chunk-1", "poc-1", "paper-1"])
@pytest.mark.parametrize("persist", [False, True])
async def test_supported_visible_references_keep_original_success_and_save_contract(
    monkeypatch, reference, persist
):
    _, _, _, scope = install(monkeypatch, response=chain_response([reference, reference]))
    session = SimpleNamespace(execute=AsyncMock(), add=Mock())

    @asynccontextmanager
    async def memory_session():
        yield session

    if persist:
        monkeypatch.setattr(tools, "session_scope", memory_session)
    result = await tools.build_attack_chain(IDENTITY, persist=persist)
    chain = result["chain"]
    assert result["found"] is True and result["tool"] == "build_attack_chain"
    assert chain["model_used"] == "synthetic-model"
    assert chain["steps"][0]["evidence_ids"] == [reference]
    assert chain["evidence_ids"] == [reference]
    if persist:
        session.execute.assert_awaited_once()
        session.add.assert_called_once()
        saved = session.add.call_args.args[0]
        assert saved.steps == chain["steps"] and saved.id == chain["id"]
    else:
        scope.assert_not_called()
        session.add.assert_not_called()


async def test_refs_not_shown_in_prompt_are_not_validated_as_visible_evidence(monkeypatch):
    gather, _, _, scope = install(monkeypatch, response=chain_response(["hidden-poc"]))
    dossier = detail()
    dossier["pocs"] *= 6
    dossier["pocs"].append({"id": "hidden-poc", "title": "Not in prompt"})
    gather.return_value = dossier, [snippet()]
    result = await tools.build_attack_chain(IDENTITY)
    assert result["status"] == "invalid_evidence"
    scope.assert_not_called()


@pytest.mark.parametrize("name", ["assess_impact", "compare_cves"])
async def test_evidence_backed_readonly_enrichment_keeps_success_shape(monkeypatch, name):
    response = {"summary": "Synthetic evidence-backed response"}
    _, _, chat, scope = install(monkeypatch, response=response)
    argument = [IDENTITY, "CVE-2026-88888"] if name == "compare_cves" else IDENTITY
    result = await getattr(tools, name)(argument)
    assert result["assessment" if name == "assess_impact" else "comparison"] == response
    assert set(result["evidence_ids"]) == {"chunk-1"}
    chat.assert_awaited_once()
    scope.assert_not_called()


async def test_real_gather_retrieval_failure_cannot_turn_into_a_generated_chain(monkeypatch):
    monkeypatch.setattr(tools, "get_cve_detail", AsyncMock(return_value=detail()))
    monkeypatch.setattr(
        tools,
        "get_retriever",
        lambda: SimpleNamespace(retrieve=AsyncMock(side_effect=RuntimeError("synthetic"))),
    )
    llm = Mock(side_effect=AssertionError("unexpected model"))
    scope = Mock(side_effect=AssertionError("unexpected SQL"))
    monkeypatch.setattr(tools, "get_llm", llm)
    monkeypatch.setattr(tools, "session_scope", scope)
    result = await tools.build_attack_chain(IDENTITY)
    assert result["status"] == "insufficient_evidence"
    llm.assert_not_called()
    scope.assert_not_called()


async def test_executor_records_deterministic_refusal_as_degraded_without_retry(monkeypatch):
    gather, llm, _, scope = install(monkeypatch, evidence=[])
    spec = ToolSpec(
        name="build_attack_chain",
        description="Synthetic evidence-refusal integration test",
        args={"cve_id": "CVE"},
        handler=tools.build_attack_chain,
    )
    monkeypatch.setattr(executor, "get_tool", lambda name: spec)
    result = await executor.tool_executor(
        {"pending_tool_calls": [{"name": "build_attack_chain", "arguments": {"cve_id": IDENTITY}}]}
    )
    assert result["tool_calls"][0]["status"] == "error"
    assert result["tool_calls"][0]["attempts"] == 1
    assert result["degraded"] is True
    assert not result.get("attack_chains")
    gather.assert_awaited_once()
    llm.assert_not_called()
    scope.assert_not_called()
