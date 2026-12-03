"""14 张表的 ORM 定义 —— 双方唯一的数据契约。

归属：【队友】负责写入 sources / documents / cves / pocs / papers / assets 等，
      【你】只读，唯一例外是回写 documents.index_status 与 documents.chunk_count。
改动本文件前请先更新 docs/DATA_CONTRACT.md 并双方确认。
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    Boolean,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from shared.db import Base

# ---------------------------------------------------------------- ① 情报源

class Source(Base):
    __tablename__ = "sources"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(255), unique=True)
    kind: Mapped[str] = mapped_column(String(32))            # rss | api | html
    category: Mapped[str] = mapped_column(String(32))        # DocType
    base_url: Mapped[str] = mapped_column(Text)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    schedule_cron: Mapped[str | None] = mapped_column(String(64))
    parser_config: Mapped[dict] = mapped_column(JSONB, default=dict)
    cursor: Mapped[dict] = mapped_column(JSONB, default=dict)  # 增量游标
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_status: Mapped[str | None] = mapped_column(String(32))
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)
    doc_count: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ---------------------------------------------------------------- ② 文档（数据交接表）

class Document(Base):
    __tablename__ = "documents"
    __table_args__ = (
        UniqueConstraint("source_id", "external_id", name="uq_documents_source_external"),
        UniqueConstraint("content_hash", name="uq_documents_content_hash"),
        Index("ix_documents_type_published", "doc_type", "published_at"),
        Index("ix_documents_index_status", "index_status"),
        Index("ix_documents_ai_category", "ai_security_category"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    source_id: Mapped[str] = mapped_column(String(64), index=True)
    external_id: Mapped[str] = mapped_column(String(512))
    doc_type: Mapped[str] = mapped_column(String(32))
    title: Mapped[str] = mapped_column(Text)
    summary: Mapped[str | None] = mapped_column(Text)
    body_text: Mapped[str] = mapped_column(Text)
    url: Mapped[str] = mapped_column(Text)
    lang: Mapped[str] = mapped_column(String(8), default="en")
    author: Mapped[str | None] = mapped_column(String(255))
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    content_hash: Mapped[str] = mapped_column(String(64))
    revision: Mapped[int] = mapped_column(Integer, default=1)

    cve_ids: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    vendors: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    products: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    tags: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    severity: Mapped[str] = mapped_column(String(16), default="unknown")

    # ★ 赛题核心：AI 安全领域打标
    ai_security_category: Mapped[str] = mapped_column(String(32), default="unknown")
    ai_security_confidence: Mapped[float | None] = mapped_column(Numeric(3, 2))

    # ★ 由【你】回写的两个字段
    chunk_count: Mapped[int] = mapped_column(Integer, default=0)
    index_status: Mapped[str] = mapped_column(String(16), default="pending")
    index_error: Mapped[str | None] = mapped_column(Text)
    indexed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    meta: Mapped[dict] = mapped_column(JSONB, default=dict)


# ---------------------------------------------------------------- ③ 分块（你写）

class Chunk(Base):
    __tablename__ = "chunks"
    __table_args__ = (
        UniqueConstraint("document_id", "chunk_index", name="uq_chunks_doc_idx"),
        Index("ix_chunks_document", "document_id", "chunk_index"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    document_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("documents.id", ondelete="CASCADE"), index=True
    )
    chunk_index: Mapped[int] = mapped_column(Integer)
    chunk_type: Mapped[str] = mapped_column(String(16), default="body")  # meta|body|code
    text: Mapped[str] = mapped_column(Text)
    token_count: Mapped[int] = mapped_column(Integer, default=0)
    section_path: Mapped[str | None] = mapped_column(String(512))
    qdrant_point_id: Mapped[str] = mapped_column(String(64))
    embedded: Mapped[bool] = mapped_column(Boolean, default=False)
    meta: Mapped[dict] = mapped_column(JSONB, default=dict)


# ---------------------------------------------------------------- ④ CVE

class CveRecord(Base):
    __tablename__ = "cves"
    __table_args__ = (
        Index("ix_cves_severity_published", "severity", "published_at"),
        Index("ix_cves_cvss", "cvss_score"),
    )

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    title: Mapped[str | None] = mapped_column(Text)
    description: Mapped[str] = mapped_column(Text, default="")
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cvss_score: Mapped[float | None] = mapped_column(Numeric(3, 1))
    cvss_vector: Mapped[str | None] = mapped_column(String(128))
    cvss_version: Mapped[str | None] = mapped_column(String(8))
    severity: Mapped[str] = mapped_column(String(16), default="unknown")
    cwe_ids: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    cpe_matches: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    vendors: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    products: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    affected_versions: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    fixed_versions: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    exploit_maturity: Mapped[str] = mapped_column(String(16), default="unknown")
    patch_available: Mapped[bool | None] = mapped_column(Boolean)
    kev_listed: Mapped[bool] = mapped_column(Boolean, default=False)
    # 三态语义：NULL=未检查 KEV；有值=已检查（此时 kev_listed 的 true/false 才有意义）
    kev_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # EPSS 利用概率富化。全部可空、无默认：NULL=无已验证事实，不是概率 0。
    # epss_checked_at 三态锚点：NULL=未查验；有值=已按某模型日查验（score 有值=已列入该快照）。
    epss_score: Mapped[float | None] = mapped_column(Numeric(6, 5))
    epss_percentile: Mapped[float | None] = mapped_column(Numeric(6, 5))
    epss_score_date: Mapped[datetime | None] = mapped_column(Date)
    epss_model_version: Mapped[str | None] = mapped_column(String(64))
    epss_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # ★ AI 安全领域标识（继承自关联文档）
    ai_security_category: Mapped[str] = mapped_column(String(32), default="unknown")

    poc_count: Mapped[int] = mapped_column(Integer, default=0)
    paper_count: Mapped[int] = mapped_column(Integer, default=0)
    doc_count: Mapped[int] = mapped_column(Integer, default=0)
    enrichment_steps: Mapped[dict] = mapped_column(JSONB, default=dict)
    enriched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


# ---------------------------------------------------------------- ⑤⑥⑦ 关联表

class CveDocument(Base):
    __tablename__ = "cve_documents"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    document_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    relation: Mapped[str] = mapped_column(String(16), default="mention")
    confidence: Mapped[float | None] = mapped_column(Numeric(3, 2))


class PocCve(Base):
    __tablename__ = "poc_cves"

    poc_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True, index=True)
    confidence: Mapped[float | None] = mapped_column(Numeric(3, 2))


class PaperCve(Base):
    __tablename__ = "paper_cves"

    paper_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True, index=True)
    score: Mapped[float | None] = mapped_column(Numeric(4, 3))


# ---------------------------------------------------------------- ⑧ POC

class Poc(Base):
    __tablename__ = "pocs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    url: Mapped[str] = mapped_column(Text, unique=True)
    repo_full_name: Mapped[str | None] = mapped_column(String(255))
    title: Mapped[str | None] = mapped_column(Text)
    language: Mapped[str | None] = mapped_column(String(64))
    stars: Mapped[int | None] = mapped_column(Integer)
    description: Mapped[str | None] = mapped_column(Text)
    snippet: Mapped[str | None] = mapped_column(Text)
    poc_type: Mapped[str] = mapped_column(String(32), default="other")
    weaponized: Mapped[bool] = mapped_column(Boolean, default=False)
    has_code: Mapped[bool] = mapped_column(Boolean, default=False)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    meta: Mapped[dict] = mapped_column(JSONB, default=dict)


# ---------------------------------------------------------------- ⑨ 论文

class Paper(Base):
    __tablename__ = "papers"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    arxiv_id: Mapped[str | None] = mapped_column(String(64), unique=True)
    title: Mapped[str] = mapped_column(Text)
    abstract: Mapped[str | None] = mapped_column(Text)
    authors: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    categories: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    pdf_url: Mapped[str | None] = mapped_column(Text)
    relevance_score: Mapped[float | None] = mapped_column(Numeric(4, 3))


# ---------------------------------------------------------------- ⑩⑪ 资产

class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("name", name="uq_assets_name"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(255))
    asset_type: Mapped[str] = mapped_column(String(32), default="service")
    vendor: Mapped[str | None] = mapped_column(String(128))
    product: Mapped[str | None] = mapped_column(String(128))
    version: Mapped[str | None] = mapped_column(String(64))
    environment: Mapped[str] = mapped_column(String(16), default="unknown")
    exposure: Mapped[str] = mapped_column(String(24), default="unknown")
    criticality: Mapped[str] = mapped_column(String(16), default="medium")
    owner: Mapped[str | None] = mapped_column(String(128))
    tags: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class AffectedAsset(Base):
    __tablename__ = "affected_assets"

    asset_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True, index=True)
    match_type: Mapped[str] = mapped_column(String(24), default="product_name")
    exposure: Mapped[str] = mapped_column(String(24), default="unknown")
    remediable: Mapped[bool | None] = mapped_column(Boolean)
    evidence: Mapped[dict] = mapped_column(JSONB, default=dict)


# ---------------------------------------------------------------- ⑫ 攻击链（你写）

class AttackChain(Base):
    __tablename__ = "attack_chains"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    cve_id: Mapped[str | None] = mapped_column(String(32), index=True)
    title: Mapped[str] = mapped_column(Text)
    summary: Mapped[str | None] = mapped_column(Text)
    chain_type: Mapped[str] = mapped_column(String(32), default="cve_exploit")
    severity: Mapped[str] = mapped_column(String(16), default="unknown")
    confidence: Mapped[float | None] = mapped_column(Numeric(3, 2))
    # [{order,title,description,technique_id,tactic,evidence_ids[]}]
    steps: Mapped[list] = mapped_column(JSONB, default=list)
    evidence_ids: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    model_used: Mapped[str | None] = mapped_column(String(128))


# ---------------------------------------------------------------- ⑬ 运行轨迹（你写）

class AgentRun(Base):
    __tablename__ = "agent_runs"
    __table_args__ = (Index("ix_agent_runs_thread", "thread_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    thread_id: Mapped[str] = mapped_column(String(64), index=True)
    question: Mapped[str] = mapped_column(Text)
    standalone_question: Mapped[str | None] = mapped_column(Text)
    intent: Mapped[str | None] = mapped_column(String(24))
    status: Mapped[str] = mapped_column(String(16), default="running")
    plan: Mapped[list] = mapped_column(JSONB, default=list)
    steps: Mapped[list] = mapped_column(JSONB, default=list)
    tool_calls: Mapped[list] = mapped_column(JSONB, default=list)
    citations: Mapped[list] = mapped_column(JSONB, default=list)
    answer: Mapped[str | None] = mapped_column(Text)
    evidence_count: Mapped[int] = mapped_column(Integer, default=0)
    critic_verdict: Mapped[dict] = mapped_column(JSONB, default=dict)
    confidence: Mapped[float | None] = mapped_column(Numeric(4, 3))
    degraded: Mapped[bool] = mapped_column(Boolean, default=False)
    degradation_reasons: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    tokens: Mapped[int] = mapped_column(Integer, default=0)
    latency_ms: Mapped[int] = mapped_column(Integer, default=0)
    model_used: Mapped[str | None] = mapped_column(String(128))
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


# ---------------------------------------------------------------- ⑭ 反馈（可选）

class Feedback(Base):
    __tablename__ = "feedback"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_id: Mapped[str] = mapped_column(String(64), index=True)
    rating: Mapped[str] = mapped_column(String(8))       # up | down
    category: Mapped[str | None] = mapped_column(String(32))
    comment: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


__all__ = [
    "Source", "Document", "Chunk", "CveRecord", "CveDocument", "PocCve", "PaperCve",
    "Poc", "Paper", "Asset", "AffectedAsset", "AttackChain", "AgentRun", "Feedback",
]
