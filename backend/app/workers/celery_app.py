from __future__ import annotations

from celery import Celery
from celery.schedules import crontab

from app.core.config import get_settings

settings = get_settings()

celery_app = Celery(
    "blacktrace",
    broker=settings.celery_broker_url,
    backend=settings.celery_result_backend,
    include=[
        "app.integrations.nvd.tasks",
        "app.integrations.cisa.tasks",
        "app.simulator.tasks",
        "app.workers.tasks",
    ],
)
celery_app.conf.update(
    task_ignore_result=False,
    timezone="UTC",
    enable_utc=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_soft_time_limit=3300,
    task_time_limit=3600,
    # NVD incremental every 2 hours, CISA KEV every 6 hours, daily snapshots, weekly/monthly reports.
    beat_schedule={
        "nvd-incremental-every-2h": {
            "task": "app.integrations.nvd.tasks.incremental_sync",
            "schedule": crontab(minute=5, hour="*/2"),
        },
        "cisa-kev-every-6h": {
            "task": "app.integrations.cisa.tasks.sync_kev",
            "schedule": crontab(minute=20, hour="*/6"),
        },
        "daily-security-score-snapshots": {
            "task": "app.workers.tasks.store_daily_score_snapshots",
            "schedule": crontab(minute=10, hour=0),
        },
        "weekly-security-report": {
            "task": "app.workers.tasks.generate_weekly_reports",
            "schedule": crontab(minute=30, hour=6, day_of_week="monday"),
        },
        "monthly-security-report": {
            "task": "app.workers.tasks.generate_monthly_reports",
            "schedule": crontab(minute=45, hour=6, day_of_month="1"),
        },
    },
)
