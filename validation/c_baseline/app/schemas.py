"""对外 API 的 Pydantic 模型（Streamlit 与前端共用）。"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


# ---------------------------------------------------------------- 检索

class RetrievedChunk(BaseModel):
    model_config = ConfigDict(extra="ignore")

    chunk_id: str
    document_id: str
    text: str
    score: float = 0.0
    rank: int = 0
    mode: str = "hybrid"
    rerank_score: float | None = None
    doc_type: str = "other"
    title: str = ""
    url: str = ""
    source_name: str = ""
    published_at: datetime | None = None
    section_path: str | None = None
    matched_fields: list[str] = Field(default_factory=list)
    ai_security_category: str = "unknown"
    cve_ids: list[str] = Field(default_factory=list)


class Citation(BaseModel):
    index: int = Field(ge=1)
    chunk_id: str
    document_id: str
    title: str
    url: str
    source_name: str = ""
    doc_type: str = "other"
    published_at: datetime | None = None
    quote: str = ""
    score: float = 0.0
    support_type: Literal["direct", "inferred", "background"] = "direct"


class RetrievalStats(BaseModel):
    mode: str = "hybrid"
    candidates: int = 0
    returned: int = 0
    rerank_enabled: bool = False
    latency_ms: int = 0
    degraded_reason: str | None = None


# ---------------------------------------------------------------- 问答

class QARequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    question: str = Field(min_length=1, max_length=4000)
    thread_id: str | None = None
    top_k: int = Field(8, ge=1, le=30)
    doc_types: list[str] | None = None
    ai_security_only: bool = False
    enable_graph: bool = False
    debug: bool = False


class PlanStep(BaseModel):
    step_id: str
    agent: str
    objective: str
    status: str = "pending"


class ToolCallRecord(BaseModel):
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    status: str = "ok"
    attempts: int = 1
    latency_ms: int = 0
    error: str | None = None
    fallback_used: str | None = None


class StepRecord(BaseModel):
    step_index: int
    agent: str
    summary: str
    latency_ms: int = 0
    degraded: bool = False


class ReviewIssue(BaseModel):
    code: str
    severity: Literal["blocker", "major", "minor"] = "minor"
    message: str
    citation_index: int | None = None


class CriticVerdict(BaseModel):
    verdict: Literal["approve", "revise", "reject"] = "approve"
    issues: list[ReviewIssue] = Field(default_factory=list)
    coverage_score: float = 0.0
    faithfulness_score: float = 0.0
    citation_precision: float = 1.0
    round: int = 1
    rationale: str | None = None


class AttackChainStep(BaseModel):
    order: int
    title: str
    description: str = ""
    technique_id: str | None = None
    tactic: str | None = None
    evidence_ids: list[str] = Field(default_factory=list)


class AttackChainOut(BaseModel):
    id: str
    cve_id: str | None = None
    title: str
    summary: str | None = None
    severity: str = "unknown"
    confidence: float | None = None
    steps: list[AttackChainStep] = Field(default_factory=list)


class QAResponse(BaseModel):
    run_id: str
    thread_id: str
    status: str
    intent: str
    answer: str
    citations: list[Citation] = Field(default_factory=list)
    evidence: list[RetrievedChunk] = Field(default_factory=list)
    plan: list[PlanStep] = Field(default_factory=list)
    steps: list[StepRecord] = Field(default_factory=list)
    tool_calls: list[ToolCallRecord] = Field(default_factory=list)
    critic_verdict: CriticVerdict | None = None
    attack_chains: list[AttackChainOut] = Field(default_factory=list)
    confidence: float = 0.0
    degraded: bool = False
    degradation_reasons: list[str] = Field(default_factory=list)
    retrieval_stats: RetrievalStats | None = None
    tokens: int = 0
    latency_ms: int = 0
    suggested_followups: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------- 检索接口

class SearchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str = Field(min_length=1, max_length=1000)
    top_k: int = Field(8, ge=1, le=50)
    doc_types: list[str] | None = None
    ai_security_only: bool = False
    rerank: bool = True


class SearchResponse(BaseModel):
    query: str
    results: list[RetrievedChunk] = Field(default_factory=list)
    stats: RetrievalStats


# ---------------------------------------------------------------- 情报读取

class DocumentOut(BaseModel):
    id: str
    title: str
    summary: str | None = None
    url: str
    doc_type: str
    source_name: str = ""
    lang: str = "en"
    published_at: datetime | None = None
    ingested_at: datetime | None = None
    cve_ids: list[str] = Field(default_factory=list)
    vendors: list[str] = Field(default_factory=list)
    products: list[str] = Field(default_factory=list)
    severity: str = "unknown"
    ai_security_category: str = "unknown"
    ai_security_confidence: float | None = None
    index_status: str = "pending"
    chunk_count: int = 0
    body_text: str | None = None


class CveOut(BaseModel):
    cve_id: str
    title: str | None = None
    description: str = ""
    published_at: datetime | None = None
    cvss_score: float | None = None
    cvss_vector: str | None = None
    severity: str = "unknown"
    vendors: list[str] = Field(default_factory=list)
    products: list[str] = Field(default_factory=list)
    exploit_maturity: str = "unknown"
    kev_listed: bool = False
    ai_security_category: str = "unknown"
    poc_count: int = 0
    paper_count: int = 0
    doc_count: int = 0
    fixed_versions: list[str] = Field(default_factory=list)


class PocOut(BaseModel):
    id: str
    url: str
    title: str | None = None
    repo_full_name: str | None = None
    language: str | None = None
    stars: int | None = None
    weaponized: bool = False
    description: str | None = None


class PaperOut(BaseModel):
    id: str
    arxiv_id: str | None = None
    title: str
    abstract: str | None = None
    authors: list[str] = Field(default_factory=list)
    categories: list[str] = Field(default_factory=list)
    published_at: datetime | None = None
    pdf_url: str | None = None


class SourceOut(BaseModel):
    id: str
    name: str
    kind: str
    category: str
    enabled: bool = True
    last_run_at: datetime | None = None
    last_status: str | None = None
    consecutive_failures: int = 0
    doc_count: int = 0


class PageMeta(BaseModel):
    page: int = 1
    page_size: int = 20
    total: int = 0
    has_next: bool = False


class StatsOut(BaseModel):
    documents: int = 0
    documents_indexed: int = 0
    documents_pending: int = 0
    chunks: int = 0
    cves: int = 0
    pocs: int = 0
    papers: int = 0
    assets: int = 0
    attack_chains: int = 0
    agent_runs: int = 0
    by_doc_type: dict[str, int] = Field(default_factory=dict)
    by_ai_category: dict[str, int] = Field(default_factory=dict)
    by_severity: dict[str, int] = Field(default_factory=dict)
    by_source: dict[str, int] = Field(default_factory=dict)
    llm: dict[str, Any] = Field(default_factory=dict)


class HealthOut(BaseModel):
    status: str
    version: str = "0.1.0"
    checks: dict[str, str] = Field(default_factory=dict)


# ---------------------------------------------------------------- SSE 事件

class StreamEvent(BaseModel):
    """SSE 事件统一结构（event 名 = type）。"""

    type: str
    seq: int
    run_id: str
    thread_id: str
    ts: datetime
    data: dict[str, Any] = Field(default_factory=dict)
