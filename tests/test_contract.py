"""数据契约测试 —— 跨模块契约一致性校验。

表结构或枚举被改动而 DATA_CONTRACT.md 未同步时，这里会红。
"""

from __future__ import annotations

from shared.enums import AISecurityCategory, DocType, IndexStatus, Intent, RetrievalMode
from shared.models import (
    AffectedAsset,
    AgentRun,
    Asset,
    AttackChain,
    Chunk,
    CveDocument,
    CveRecord,
    Document,
    Feedback,
    Paper,
    PaperCve,
    Poc,
    PocCve,
    Source,
)

# (模型, 必须存在的字段)
REQUIRED = {
    Source: ["id", "name", "kind", "category", "base_url", "enabled", "cursor", "doc_count"],
    Document: [
        "id",
        "source_id",
        "external_id",
        "doc_type",
        "title",
        "body_text",
        "url",
        "content_hash",
        "cve_ids",
        "vendors",
        "products",
        "severity",
        "ai_security_category",
        "ai_security_confidence",
        "chunk_count",
        "index_status",
    ],
    Chunk: ["id", "document_id", "chunk_index", "chunk_type", "text", "qdrant_point_id"],
    CveRecord: [
        "cve_id",
        "description",
        "cvss_score",
        "cvss_vector",
        "severity",
        "vendors",
        "products",
        "affected_versions",
        "fixed_versions",
        "exploit_maturity",
        "kev_listed",
        "poc_count",
        "paper_count",
    ],
    Poc: ["id", "url", "repo_full_name", "language", "stars", "weaponized"],
    Paper: ["id", "arxiv_id", "title", "abstract", "authors", "categories"],
    Asset: ["id", "name", "vendor", "product", "version", "exposure", "criticality"],
    AffectedAsset: ["asset_id", "cve_id", "match_type", "exposure"],
    AttackChain: ["id", "cve_id", "title", "steps", "evidence_ids"],
    AgentRun: [
        "id",
        "thread_id",
        "question",
        "intent",
        "status",
        "plan",
        "steps",
        "tool_calls",
        "citations",
        "answer",
        "critic_verdict",
        "confidence",
        "degraded",
        "degradation_reasons",
        "latency_ms",
    ],
    Feedback: ["id", "run_id", "rating"],
    CveDocument: ["cve_id", "document_id", "relation"],
    PocCve: ["poc_id", "cve_id"],
    PaperCve: ["paper_id", "cve_id"],
}


def test_required_columns_exist() -> None:
    for model, fields in REQUIRED.items():
        columns = set(model.__table__.columns.keys())
        missing = [f for f in fields if f not in columns]
        assert not missing, f"{model.__tablename__} 缺少契约字段：{missing}"


def test_document_index_status_default() -> None:
    assert Document.__table__.c.index_status.default.arg == IndexStatus.PENDING.value


def test_enums_are_stable() -> None:
    """枚举值是跨模块契约，改动会影响关联模块。"""
    assert set(DocType) >= {
        DocType.CVE,
        DocType.ADVISORY,
        DocType.BLOG,
        DocType.COMMUNITY,
        DocType.PAPER,
        DocType.STANDARD,
        DocType.REGULATION,
        DocType.POC,
    }
    assert set(AISecurityCategory) == {
        AISecurityCategory.INFRA,
        AISecurityCategory.MODEL_DATA,
        AISecurityCategory.APP_AGENT,
        AISecurityCategory.SUPPLY_CHAIN,
        AISecurityCategory.NONE,
        AISecurityCategory.UNKNOWN,
    }
    assert IndexStatus.PENDING.value == "pending"
    assert IndexStatus.INDEXED.value == "indexed"
    assert set(Intent) == {Intent.MONITOR, Intent.ENRICH, Intent.QA, Intent.MIXED, Intent.UNKNOWN}
    assert RetrievalMode.HYBRID.value == "hybrid"


def test_ai_security_categories_match_problem_statement() -> None:
    """四类 AI 安全风险，必须都能表达。"""
    for value in ("infra", "model_data", "app_agent", "supply_chain"):
        assert value in {c.value for c in AISecurityCategory}
