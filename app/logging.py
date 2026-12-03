"""日志：loguru 统一配置 + request_id / run_id 上下文注入。"""

from __future__ import annotations

import sys
from contextvars import ContextVar
from typing import TYPE_CHECKING

from loguru import logger

from app.config import settings

if TYPE_CHECKING:
    from loguru import Record

request_id_ctx: ContextVar[str] = ContextVar("request_id", default="-")
run_id_ctx: ContextVar[str] = ContextVar("run_id", default="-")


def _patcher(record: Record) -> None:
    record["extra"]["request_id"] = request_id_ctx.get()
    record["extra"]["run_id"] = run_id_ctx.get()


_configured = False


def setup_logging() -> None:
    global _configured
    if _configured:
        return

    logger.remove()
    if settings.log_format == "json":
        logger.add(
            sys.stdout,
            level=settings.log_level.upper(),
            serialize=True,
            backtrace=False,
            diagnose=False,
        )
    else:
        logger.add(
            sys.stdout,
            level=settings.log_level.upper(),
            format=(
                "<green>{time:HH:mm:ss.SSS}</green> | <level>{level: <7}</level> | "
                "<cyan>{extra[request_id]}</cyan> | <cyan>{extra[run_id]}</cyan> | "
                "<level>{message}</level>"
            ),
            colorize=True,
        )
    logger.configure(patcher=_patcher)
    _configured = True


def bind_request(request_id: str):
    return logger.bind(request_id=request_id)


def bind_run(run_id: str):
    return logger.bind(run_id=run_id)


__all__ = ["logger", "setup_logging", "bind_request", "bind_run", "request_id_ctx", "run_id_ctx"]
