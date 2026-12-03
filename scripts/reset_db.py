"""建表脚本（当前用 create_all 代替 Alembic）。

用法：
    python -m scripts.reset_db            # 删表重建（危险，仅开发用）
    python -m scripts.reset_db --keep     # 只建缺失的表
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.logging import logger, setup_logging  # noqa: E402
from shared.db import build_database_url, create_all, dispose_engine, drop_all  # noqa: E402


async def main(reset: bool) -> None:
    setup_logging()
    logger.info(f"数据库：{build_database_url().split('@')[-1]}")
    if reset:
        logger.warning("正在删除全部表…")
        await drop_all()
    await create_all()
    logger.info("建表完成")
    await dispose_engine()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="初始化数据库表结构")
    parser.add_argument("--keep", action="store_true", help="保留已有数据，只建缺失的表")
    args = parser.parse_args()
    asyncio.run(main(reset=not args.keep))
