"""初始化独立演示库：创建 aisi_demo 数据库并灌入合成演示数据。

用法：
    python -m scripts.init_demo_db

安全边界：
- 只在独立 demo 库（aisi_demo）写合成数据，不触碰当前 DATABASE_URL 指向的真实库；
- 不经过 A 采集/富化/交付链路，不写 A 内部表；
- 不索引（wait_index=False），不触碰 Qdrant；Qdrant 隔离由运行 demo API 时单独指定集合完成。
"""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import asyncpg  # noqa: E402

from app.config import settings  # noqa: E402

DEMO_DB = "aisi_demo"
DEMO_COLLECTION = "intel_knowledge_demo"


async def _ensure_database() -> None:
    conn = await asyncpg.connect(
        host=settings.postgres_host,
        port=settings.postgres_port,
        user=settings.postgres_user,
        password=settings.postgres_password,
        database="postgres",
    )
    try:
        exists = await conn.fetchval("SELECT 1 FROM pg_database WHERE datname = $1", DEMO_DB)
        if exists:
            print(f"[init_demo_db] 数据库 {DEMO_DB} 已存在，直接复用")
        else:
            await conn.execute(f'CREATE DATABASE "{DEMO_DB}"')
            print(f"[init_demo_db] 已创建数据库 {DEMO_DB}")
    finally:
        await conn.close()


def main() -> None:
    asyncio.run(_ensure_database())

    os.environ["DATABASE_URL"] = (
        f"postgresql+asyncpg://{settings.postgres_user}:{settings.postgres_password}"
        f"@{settings.postgres_host}:{settings.postgres_port}/{DEMO_DB}"
    )

    from scripts.seed_demo_data import seed

    asyncio.run(seed(force=True, wait_index=False))

    print("\n[done] 演示库已就绪。用以下命令让 API 指向 demo 库（含独立向量集合）：")
    print(f'  $env:DATABASE_URL="{os.environ["DATABASE_URL"]}"')
    print(f'  $env:QDRANT_COLLECTION="{DEMO_COLLECTION}"')
    print("  uvicorn app.main:app --host 127.0.0.1 --port 8000")
    print("\n说明：会话管理页需要真实问答产生 agent_runs；seed 不伪造问答历史。")


if __name__ == "__main__":
    main()
