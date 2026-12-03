"""只读数据访问层 —— 【你】只读队友写的表，不写。

唯一的回写发生在 app/rag/indexer.py（更新 documents.index_status / chunk_count）。
"""

from app.repo.cves import get_cve, get_cve_detail, list_attack_chains, list_cves
from app.repo.documents import get_document, list_documents, list_sources
from app.repo.stats import overview

__all__ = [
    "get_cve", "get_cve_detail", "list_attack_chains", "list_cves",
    "get_document", "list_documents", "list_sources",
    "overview",
]
