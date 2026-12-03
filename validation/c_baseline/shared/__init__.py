"""数据契约层：两人共用的表结构与枚举。

归属：models.py 由【队友】维护（采集/富化写库），【你】只读不改。
"""

from shared.db import Base, create_all, get_engine, get_sessionmaker, session_scope
from shared.enums import (
    AgentName,
    AISecurityCategory,
    DocType,
    IndexStatus,
    Intent,
    RetrievalMode,
    RunStatus,
    Severity,
    TaskStatus,
    Verdict,
)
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

__all__ = [
    "Base", "create_all", "get_engine", "get_sessionmaker", "session_scope",
    "AgentName", "AISecurityCategory", "DocType", "IndexStatus", "Intent",
    "RetrievalMode", "RunStatus", "Severity", "TaskStatus", "Verdict",
    "AffectedAsset", "AgentRun", "Asset", "AttackChain", "Chunk", "CveDocument",
    "CveRecord", "Document", "Feedback", "Paper", "PaperCve", "Poc", "PocCve", "Source",
]
