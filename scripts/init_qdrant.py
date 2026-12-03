"""初始化 Qdrant 集合与 payload 索引。

用法：
    python -m scripts.init_qdrant              # 幂等创建
    python -m scripts.init_qdrant --recreate   # 删除重建（切换 embedding 维度时用）
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import settings  # noqa: E402
from app.logging import logger, setup_logging  # noqa: E402
from app.rag.qdrant_store import close_store, get_store  # noqa: E402


async def main(recreate: bool) -> None:
    setup_logging()
    logger.info(
        f"Qdrant: {settings.qdrant_url} | 集合: {settings.qdrant_collection} | "
        f"dense 维度: {settings.embedding_dim}"
    )
    store = get_store()
    await store.ensure_collection(recreate=recreate)
    logger.info(f"完成，当前点数：{await store.count()}")
    await close_store()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="初始化 Qdrant 集合")
    parser.add_argument("--recreate", action="store_true", help="删除并重建集合")
    args = parser.parse_args()
    asyncio.run(main(recreate=args.recreate))
