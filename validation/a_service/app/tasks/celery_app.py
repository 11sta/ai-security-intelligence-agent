from celery import Celery

from app.config import get_settings

settings = get_settings()
celery_app = Celery(
    "intelligence",
    broker=settings.redis_url,
    backend=settings.redis_url,
    # ``include`` is resolved when the app finalizes (worker startup), not at
    # construction time — which is what keeps ``app.tasks.collect`` from importing
    # this module before ``celery_app`` exists.
    include=["app.tasks.collect"],
)
celery_app.conf.update(
    timezone="Asia/Shanghai",
    task_track_started=True,
    broker_connection_retry_on_startup=True,
    beat_schedule={
        "dispatch-enabled-sources": {
            "task": "app.tasks.collect.dispatch_enabled_sources",
            "schedule": settings.dispatch_interval_seconds,
        },
    },
)
