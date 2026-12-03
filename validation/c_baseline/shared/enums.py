"""全局枚举 —— 双方共用的"词汇表"，改动需双方确认。"""

from __future__ import annotations

from enum import StrEnum


class DocType(StrEnum):
    CVE = "cve"
    ADVISORY = "advisory"           # 厂商公告
    BLOG = "blog"                   # 安全博客
    COMMUNITY = "community"         # 安全社区
    PAPER = "paper"                 # 学术论文
    STANDARD = "standard"           # 技术标准
    REGULATION = "regulation"       # 政策法规
    POC = "poc"
    OTHER = "other"


class AISecurityCategory(StrEnum):
    """赛题附件给出的 AI 安全风险分类（①-④）。"""

    INFRA = "infra"                 # ① AI 基础设施/推理框架（Ollama、vLLM、Triton…）
    MODEL_DATA = "model_data"       # ② 模型与数据层（提示词注入、系统提示词泄露、数据投毒…）
    APP_AGENT = "app_agent"         # ③ AI 应用与智能体
    SUPPLY_CHAIN = "supply_chain"   # ④ 供应链
    NONE = "none"                   # 与 AI 安全无关
    UNKNOWN = "unknown"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NONE = "none"
    UNKNOWN = "unknown"


class IndexStatus(StrEnum):
    PENDING = "pending"             # 队友插入后的初始态
    INDEXED = "indexed"             # 你已完成分块+向量化
    SKIPPED = "skipped"
    FAILED = "failed"


class RetrievalMode(StrEnum):
    DENSE = "dense"
    SPARSE = "sparse"
    HYBRID = "hybrid"
    KEYWORD_ONLY = "keyword_only"   # 降级：无 embedding 时


class Intent(StrEnum):
    MONITOR = "monitor"
    ENRICH = "enrich"
    QA = "qa"
    MIXED = "mixed"
    UNKNOWN = "unknown"


class AgentName(StrEnum):
    SUPERVISOR = "supervisor"
    MONITOR = "monitor_agent"
    ENRICHMENT = "enrichment_agent"
    QA = "qa_agent"
    CRITIC = "critic_agent"
    SYNTHESIZER = "synthesizer"
    FALLBACK = "fallback"


class RunStatus(StrEnum):
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    DEGRADED = "degraded"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Verdict(StrEnum):
    APPROVE = "approve"
    REVISE = "revise"
    REJECT = "reject"


class TaskStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
