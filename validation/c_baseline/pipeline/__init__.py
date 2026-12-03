"""pipeline 包占位 —— 【队友】负责实现。

本包预留了与 app/ 的边界：
    pipeline/worker.py        APScheduler 常驻入口（docker compose 中独立容器）
    pipeline/sources/         7 类情报源适配器
    pipeline/aisec/           AI 安全领域打标（写入 documents.ai_security_category）
    pipeline/enrich/          离线批量富化（CVSS / POC / 论文 / 资产匹配）
    pipeline/ingest.py        唯一写入口

约定：队友写入 documents 时必须置 index_status='pending'，
      app/rag/indexer.py 会在下一轮扫描时自动建索引。
"""

__all__: list[str] = []
