from __future__ import annotations

import importlib
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.graph.nodes._base import render_evidence
from app.graph.nodes.critic import critic_agent
from app.graph.nodes.tools import (
    _structured_cve_evidence,
    _structured_related_evidence,
    tool_executor,
)
from app.graph.prompts import CRITIC_SYSTEM, QA_DRAFT_SYSTEM
from app.graph.state import dedup_evidence
from app.runtime import AgentRuntime
from app.schemas import Citation
from app.tools.registry import ToolSpec

synth_module = importlib.import_module("app.graph.nodes.synthesizer")
critic_module = importlib.import_module("app.graph.nodes.critic")
tool_node_module = importlib.import_module("app.graph.nodes.tools")


def structured_result(*, sources: list[dict] | None = None) -> dict:
    return {
        "found": True,
        "cve": {
            "cve_id": "CVE-2025-32434",
            "title": "PyTorch RCE",
            "cvss_score": 9.3,
            "cvss_version": "4.0",
            "cwe_ids": ["CWE-502"],
            "affected_versions": ["pytorch < 2.6.0"],
            "fixed_versions": ["torch 2.6.0"],
        },
        "source_documents": sources or [],
    }


def source_document() -> dict:
    return {
        "document_id": "cna-doc-1",
        "title": "CVE-2025-32434 CVE Record",
        "url": "https://www.cve.org/CVERecord?id=CVE-2025-32434",
        "source_name": "CVE Program / original named CNA",
        "published_at": "2025-04-18T15:48:18.851000+00:00",
        "relation": "cve_id_match",
    }


def test_structured_cve_evidence_keeps_record_and_related_source_provenance():
    evidence = _structured_cve_evidence(structured_result(sources=[source_document()]))

    assert evidence is not None
    assert evidence["evidence_id"] == "cve-record:CVE-2025-32434"
    assert evidence["record_id"] == "CVE-2025-32434"
    assert evidence["structured_fields"]["cvss_score"] == 9.3
    assert evidence["source_documents"][0]["document_id"] == "cna-doc-1"
    assert "未提供逐字段来源映射" in render_evidence([evidence])


def test_structured_cve_fields_are_not_evidence_without_a_real_source_document():
    assert _structured_cve_evidence(structured_result()) is None
    invalid_source = {**source_document(), "url": "javascript:alert(1)"}
    assert _structured_cve_evidence(structured_result(sources=[invalid_source])) is None
    non_tls_source = {**source_document(), "url": "http://example.org/advisory"}
    assert _structured_cve_evidence(structured_result(sources=[non_tls_source])) is None


def test_related_records_require_public_https_urls_and_never_expose_assets():
    result = {
        "pocs": [
            {
                "id": "poc-1",
                "title": "Repository metadata",
                "repo_full_name": "example/poc",
                "url": "https://github.com/example/poc",
                "stars": 3,
            },
            {"id": "poc-http", "title": "No TLS", "url": "http://example.org/poc"},
            {"id": "poc-userinfo", "title": "Credential URL", "url": "https://user:pass@example.org/poc"},
            {"id": "poc-no-url", "title": "No URL"},
            {"title": "Missing record id", "url": "https://example.org/poc"},
        ],
        "papers": [
            {
                "id": "paper-1",
                "title": "Research record",
                "arxiv_id": "2501.12345",
                "pdf_url": "https://arxiv.org/pdf/2501.12345",
            },
            {"id": "paper-js", "title": "Unsafe", "pdf_url": "javascript:alert(1)"},
        ],
        "assets": [{"id": "asset-secret", "name": "Internal host"}],
    }

    evidence = _structured_related_evidence(result)

    assert [(item["record_type"], item["record_id"]) for item in evidence] == [
        ("poc", "poc-1"),
        ("paper", "paper-1"),
    ]
    assert all(item["url"].startswith("https://") for item in evidence)
    assert all("asset-secret" not in str(item) for item in evidence)
    assert "未独立验证" in evidence[0]["text"]
    assert "未独立验证" in evidence[1]["text"]


def test_related_records_require_at_least_one_displayable_field():
    assert (
        _structured_related_evidence({"pocs": [{"id": "poc-empty", "url": "https://example.org/poc"}]}) == []
    )


def test_structured_citation_schema_rejects_malformed_public_urls():
    with pytest.raises(ValueError, match="public HTTPS URL"):
        Citation(
            index=1,
            evidence_type="structured_record",
            record_type="poc",
            record_id="poc-1",
            structured_fields={"title": "Repository"},
            title="Repository",
            url="https://",
        )

    with pytest.raises(ValueError, match="public HTTPS URL"):
        Citation(
            index=1,
            evidence_type="structured_record",
            record_type="paper",
            record_id="paper-1",
            structured_fields={"title": "Paper"},
            title="Paper",
            url="https://example.org/paper\n",
        )

    with pytest.raises(ValueError, match="public HTTPS URL"):
        Citation(
            index=1,
            evidence_type="structured_cve",
            record_id="CVE-2025-32434",
            structured_fields={"cvss_score": 9.3},
            source_documents=[
                {
                    "document_id": "doc-1",
                    "title": "CVE Record",
                    "url": "https://user:pass@example.org/cve",
                }
            ],
            title="CVE-2025-32434",
            url="",
        )


def test_related_record_evidence_renders_type_and_evidence_limitations():
    evidence = _structured_related_evidence(
        {
            "pocs": [
                {
                    "id": "poc-1",
                    "title": "Repository metadata",
                    "url": "https://github.com/example/poc",
                }
            ]
        }
    )

    rendered = render_evidence(evidence)

    assert "C 端关联 poc 记录" in rendered
    assert "POC 元数据不代表代码安全、可运行或有效" in rendered
    assert "https://github.com/example/poc" in rendered


def test_qa_prompt_blocks_unattributed_first_person_and_inferred_temporal_claims():
    assert "不得推断作者或发现者身份" in QA_DRAFT_SYSTEM
    assert "不添加" in QA_DRAFT_SYSTEM
    assert "除非来源明确记载了变化" in QA_DRAFT_SYSTEM
    assert "不要主动扩写该类别的缺失情况" in QA_DRAFT_SYSTEM
    assert "来源未记载的时间变化含义" in CRITIC_SYSTEM
    assert '包括"未发现/未提供"等否定陈述' in CRITIC_SYSTEM


async def test_cve_lookup_executor_adds_structured_evidence_only_with_sources(monkeypatch):
    handler = AsyncMock(return_value=structured_result(sources=[source_document()]))
    spec = ToolSpec(
        name="cve_lookup",
        description="synthetic CVE lookup",
        args={"cve_id": "CVE identifier"},
        handler=handler,
    )
    monkeypatch.setattr(tool_node_module, "get_tool", lambda name: spec if name == "cve_lookup" else None)

    updates = await tool_executor(
        {"pending_tool_calls": [{"name": "cve_lookup", "arguments": {"cve_id": "CVE-2025-32434"}}]}
    )

    assert len(updates["evidence"]) == 1
    assert updates["evidence"][0]["evidence_type"] == "structured_cve"
    assert updates["evidence"][0]["structured_fields"]["cvss_score"] == 9.3
    handler.assert_awaited_once_with(cve_id="CVE-2025-32434")


async def test_cve_lookup_executor_adds_only_linked_public_related_records(monkeypatch):
    result = structured_result(sources=[source_document()])
    result["pocs"] = [
        {
            "id": "poc-1",
            "title": "Repository metadata",
            "url": "https://github.com/example/poc",
        }
    ]
    result["papers"] = [
        {
            "id": "paper-1",
            "title": "Research record",
            "pdf_url": "https://arxiv.org/pdf/2501.12345",
        }
    ]
    result["assets"] = [{"id": "asset-internal", "name": "Sensitive host"}]
    spec = ToolSpec(
        name="cve_lookup",
        description="synthetic CVE lookup",
        args={"cve_id": "CVE identifier"},
        handler=AsyncMock(return_value=result),
    )
    monkeypatch.setattr(tool_node_module, "get_tool", lambda name: spec if name == "cve_lookup" else None)

    updates = await tool_executor(
        {"pending_tool_calls": [{"name": "cve_lookup", "arguments": {"cve_id": "CVE-2025-32434"}}]}
    )

    assert [item["evidence_type"] for item in updates["evidence"]] == [
        "structured_cve",
        "structured_record",
        "structured_record",
    ]
    assert [item["record_id"] for item in updates["evidence"][1:]] == ["poc-1", "paper-1"]
    assert "asset-internal" not in str(updates["evidence"])


def test_evidence_dedup_keeps_chunk_and_structured_record_with_distinct_keys():
    chunk = {"chunk_id": "same", "document_id": "doc", "score": 0.1}
    record = {"evidence_id": "cve-record:CVE-1", "record_id": "CVE-1", "score": 0}
    assert dedup_evidence([], [chunk, record, {**chunk, "score": 0.9}]) == [
        {**chunk, "score": 0.9},
        record,
    ]


async def test_synthesizer_emits_structured_and_chunk_citations_without_model_call():
    chunk = {
        "chunk_id": "chunk-1",
        "document_id": "doc-1",
        "title": "CVE Record",
        "url": "https://www.cve.org/CVERecord?id=CVE-2025-32434",
        "source_name": "CVE Program",
        "doc_type": "cve",
        "text": "fixed in 2.6.0",
        "score": 0.8,
    }
    record = _structured_cve_evidence(structured_result(sources=[source_document()]))
    assert record is not None
    result = await synth_module.synthesizer(
        {
            "draft_answer": "结构化记录显示 CVSS 为 9.3 [1]，原文称修复版本为 2.6.0 [2]。",
            "evidence": [record, chunk],
            "critic_verdict": {
                "faithfulness_score": 1,
                "citation_precision": 1,
                "coverage_score": 1,
            },
        }
    )

    structured, original = result["citations"]
    assert structured["evidence_type"] == "structured_cve"
    assert structured["record_id"] == "CVE-2025-32434"
    assert structured["source_documents"][0]["url"].startswith("https://")
    assert "chunk_id" not in structured
    assert original["evidence_type"] == "chunk"
    assert original["chunk_id"] == "chunk-1"
    assert result["suggested_followups"]
    Citation(**structured)
    Citation(**original)


async def test_synthesizer_preserves_typed_related_record_citations():
    evidence = _structured_related_evidence(
        {
            "pocs": [
                {
                    "id": "poc-1",
                    "title": "Repository metadata",
                    "url": "https://github.com/example/poc",
                }
            ]
        }
    )
    result = await synth_module.synthesizer(
        {
            "draft_answer": "C 端存在一条 POC 仓库元数据记录 [1]，其有效性未经验证。",
            "evidence": evidence,
            "critic_verdict": {
                "faithfulness_score": 1,
                "citation_precision": 1,
                "coverage_score": 1,
            },
        }
    )

    citation = result["citations"][0]
    assert citation["evidence_type"] == "structured_record"
    assert citation["record_type"] == "poc"
    assert citation["record_id"] == "poc-1"
    assert citation["url"] == "https://github.com/example/poc"
    assert "chunk_id" not in citation
    Citation(**citation)


@pytest.mark.parametrize("issue_code", ["missing_citation", "unsupported_citation", "overclaim"])
async def test_critic_never_approves_substantive_citation_issues_marked_minor(monkeypatch, issue_code):
    model = SimpleNamespace(
        chat_json=AsyncMock(
            return_value=(
                {
                    "verdict": "approve",
                    "issues": [
                        {
                            "code": issue_code,
                            "severity": "minor",
                            "message": "该陈述需要引用或更谨慎表述",
                            "citation_index": 1,
                        }
                    ],
                    "coverage_score": 1.0,
                    "faithfulness_score": 0.9,
                },
                None,
            )
        )
    )
    monkeypatch.setattr(critic_module, "get_llm", lambda: model)
    result = await critic_agent(
        {
            "question": "结构化 CVE 记录显示什么？",
            "draft_answer": "记录显示某项事实 [1]。",
            "evidence": [{"evidence_id": "cve-record:CVE-1", "record_id": "CVE-1", "text": "字段值"}],
        }
    )
    assert result["critic_verdict"]["verdict"] == "revise"


def test_runtime_exposes_structured_citation_but_only_chunks_as_retrieval_evidence():
    record = _structured_cve_evidence(structured_result(sources=[source_document()]))
    assert record is not None
    state = {
        "run_id": "run-1",
        "thread_id": "thread-1",
        "status": "succeeded",
        "intent": "qa",
        "final_answer": "CVSS 为 9.3 [1]。",
        "evidence": [
            record,
            {"chunk_id": "chunk-1", "document_id": "doc-1", "text": "原文", "title": "CVE"},
        ],
        "citations": [
            {
                "index": 1,
                "evidence_type": "structured_cve",
                "title": "CVE-2025-32434",
                "url": "",
                "record_id": "CVE-2025-32434",
                "structured_fields": record["structured_fields"],
                "source_documents": record["source_documents"],
            }
        ],
    }

    response = AgentRuntime._to_response(AgentRuntime.__new__(AgentRuntime), state)
    assert len(response.evidence) == 1
    assert response.evidence[0].chunk_id == "chunk-1"
    assert response.citations[0].evidence_type == "structured_cve"
    assert response.citations[0].source_documents[0].document_id == "cna-doc-1"
