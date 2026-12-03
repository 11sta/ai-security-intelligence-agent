"""Agent 工具集：统一注册入口。"""

from app.tools.enrich_tools import register_enrich_tools
from app.tools.registry import (
    ToolSpec,
    all_tools,
    get_tool,
    register,
    tool_catalog,
    tool_metadata,
)
from app.tools.search_tools import register_search_tools

_registered = False


def ensure_tools_registered() -> None:
    global _registered
    if _registered:
        return
    register_search_tools()
    register_enrich_tools()
    _registered = True


ensure_tools_registered()

__all__ = [
    "ToolSpec",
    "all_tools",
    "get_tool",
    "register",
    "tool_catalog",
    "tool_metadata",
    "ensure_tools_registered",
]
