"""只读数据访问层 —— 应用侧只读采集流水线写入的表，不写。

唯一的回写发生在 app/rag/indexer.py（更新 documents.index_status / chunk_count）。
"""

from app.repo.browser import (
    delete_session,
    list_affected_assets,
    list_assets,
    list_chunks,
    list_feedback,
    list_papers,
    list_pocs,
    list_session_runs,
    list_sessions,
)
from app.repo.cves import get_cve, get_cve_detail, list_attack_chains, list_cves
from app.repo.documents import get_document, list_documents, list_sources
from app.repo.stats import overview

__all__ = [
    "delete_session",
    "get_cve",
    "get_cve_detail",
    "list_attack_chains",
    "list_cves",
    "get_document",
    "list_documents",
    "list_sources",
    "overview",
    "list_affected_assets",
    "list_assets",
    "list_chunks",
    "list_feedback",
    "list_papers",
    "list_pocs",
    "list_session_runs",
    "list_sessions",
]
