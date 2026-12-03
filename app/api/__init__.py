"""API 路由包。"""

from app.api.browser import router as browser_router
from app.api.health import router as health_router
from app.api.intel import router as intel_router
from app.api.qa import router as qa_router
from app.api.search import router as search_router

__all__ = ["browser_router", "health_router", "intel_router", "qa_router", "search_router"]
