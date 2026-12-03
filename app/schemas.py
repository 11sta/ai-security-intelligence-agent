"""对外 API 的 Pydantic 模型（Streamlit 与前端共用）。"""

from __future__ import annotations

from datetime import date, datetime
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, model_validator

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


class CitationSourceDocument(BaseModel):
    document_id: str
    title: str
    url: str
    source_name: str = ""
    published_at: datetime | None = None
    relation: str = ""

    @model_validator(mode="after")
    def validate_public_source_url(self) -> CitationSourceDocument:
        parsed = urlsplit(self.url)
        try:
            valid = (
                parsed.scheme.lower() == "https"
                and bool(parsed.hostname)
                and not any(ord(char) < 32 for char in self.url)
                and parsed.username is None
                and parsed.password is None
                and parsed.port != 0
            )
        except ValueError:
            valid = False
        if not valid:
            raise ValueError("structured citation source documents require a public HTTPS URL")
        return self


class Citation(BaseModel):
    index: int = Field(ge=1)
    evidence_type: Literal["chunk", "structured_cve", "structured_record"] = "chunk"
    chunk_id: str | None = None
    document_id: str | None = None
    title: str
    url: str
    source_name: str = ""
    doc_type: str = "other"
    published_at: datetime | None = None
    quote: str = ""
    score: float = 0.0
    support_type: Literal["direct", "inferred", "background"] = "direct"
    record_type: Literal["poc", "paper"] | None = None
    record_id: str | None = None
    structured_fields: dict[str, Any] = Field(default_factory=dict)
    omitted_structured_fields: list[str] = Field(default_factory=list)
    structured_field_locations: dict[str, list[str]] = Field(default_factory=dict)
    source_documents: list[CitationSourceDocument] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_evidence_reference(self) -> Citation:
        if self.evidence_type == "chunk" and (not self.chunk_id or not self.document_id):
            raise ValueError("chunk citations require chunk_id and document_id")
        if self.evidence_type == "structured_cve" and (
            not self.record_id or not self.structured_fields or not self.source_documents
        ):
            raise ValueError("structured CVE citations require a record, fields and source documents")
        if self.evidence_type == "structured_record" and (
            self.record_type not in {"poc", "paper"}
            or not self.record_id
            or not self.structured_fields
            or not self.url.startswith("https://")
        ):
            raise ValueError("structured POC/paper citations require a typed record, fields and HTTPS URL")
        if self.evidence_type == "structured_record":
            parsed = urlsplit(self.url)
            try:
                valid = (
                    parsed.scheme.lower() == "https"
                    and bool(parsed.hostname)
                    and not any(ord(char) < 32 for char in self.url)
                    and parsed.username is None
                    and parsed.password is None
                    and parsed.port != 0
                )
            except ValueError:
                valid = False
            if not valid:
                raise ValueError("structured POC/paper citations require a public HTTPS URL")
        return self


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
    cvss_version: str | None = None
    cwe_ids: list[str] = Field(default_factory=list)
    cpe_matches: list[str] = Field(default_factory=list)
    affected_versions: list[str] = Field(default_factory=list)
    enrichment_steps: dict[str, Any] = Field(default_factory=dict)
    severity: str = "unknown"
    vendors: list[str] = Field(default_factory=list)
    products: list[str] = Field(default_factory=list)
    exploit_maturity: str = "unknown"
    kev_listed: bool = False
    # None=未检查 KEV；有值=已检查（kev_listed 才有意义）
    kev_checked_at: datetime | None = None
    # EPSS 利用概率富化。NULL=无已验证事实（非概率 0）；checked_at 有值=已查验。
    epss_score: float | None = None
    epss_percentile: float | None = None
    epss_score_date: date | None = None
    epss_model_version: str | None = None
    epss_checked_at: datetime | None = None
    ai_security_category: str = "unknown"
    poc_count: int = 0
    paper_count: int = 0
    doc_count: int = 0
    fixed_versions: list[str] = Field(default_factory=list)
    patch_available: bool | None = None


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


class ChunkOut(BaseModel):
    id: str
    document_id: str
    chunk_index: int = 0
    chunk_type: str = "body"
    text: str = ""
    token_count: int = 0
    section_path: str | None = None
    qdrant_point_id: str = ""
    embedded: bool = False


class AssetOut(BaseModel):
    id: str
    name: str
    asset_type: str = "service"
    vendor: str | None = None
    product: str | None = None
    version: str | None = None
    environment: str = "unknown"
    exposure: str = "unknown"
    criticality: str = "medium"
    owner: str | None = None
    tags: list[str] = Field(default_factory=list)


class AffectedAssetOut(BaseModel):
    asset_id: str
    cve_id: str
    match_type: str = "product_name"
    exposure: str = "unknown"
    remediable: bool | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)


class FeedbackOut(BaseModel):
    id: str
    run_id: str
    rating: str
    category: str | None = None
    comment: str | None = None
    created_at: datetime | None = None


class SessionOut(BaseModel):
    thread_id: str
    title: str = ""
    run_count: int = 0
    first_at: datetime | None = None
    last_at: datetime | None = None
    last_status: str = "unknown"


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
