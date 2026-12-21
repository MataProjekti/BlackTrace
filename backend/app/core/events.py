"""Internal event bus + real-time pub/sub.

Events are delivered to local WebSocket subscribers and published to Redis so
multiple backend workers can serve WebSocket connections for the same org.
"""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from collections import defaultdict
from datetime import UTC, datetime
from typing import Any

from app.core.redis_client import get_redis

logger = logging.getLogger("blacktrace.events")

CHANNELS = ("alerts", "incidents", "assets", "score", "sync", "events")
QUEUE_MAXSIZE = 200

_local_subscribers: dict[str, set[asyncio.Queue[dict[str, Any]]]] = defaultdict(set)


def org_key(organization_id: uuid.UUID | str | None) -> str:
    return str(organization_id) if organization_id else "system"


def redis_channel(organization_id: uuid.UUID | str | None) -> str:
    return f"blacktrace:events:{org_key(organization_id)}"


def subscribe_local(organization_id: uuid.UUID | str | None) -> asyncio.Queue[dict[str, Any]]:
    queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=QUEUE_MAXSIZE)
    _local_subscribers[org_key(organization_id)].add(queue)
    return queue


def unsubscribe_local(organization_id: uuid.UUID | str | None, queue: asyncio.Queue[dict[str, Any]]) -> None:
    subscribers = _local_subscribers.get(org_key(organization_id))
    if not subscribers:
        return
    subscribers.discard(queue)
    if not subscribers:
        _local_subscribers.pop(org_key(organization_id), None)


def deliver_local(organization_id: uuid.UUID | str | None, payload: dict[str, Any]) -> int:
    """Deliver to in-process subscribers with backpressure (drop oldest when full)."""
    delivered = 0
    for queue in list(_local_subscribers.get(org_key(organization_id), set())):
        if queue.full():
            try:
                queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
        try:
            queue.put_nowait(payload)
            delivered += 1
        except asyncio.QueueFull:
            pass
    return delivered


async def publish_event(
    organization_id: uuid.UUID | None,
    channel: str,
    event_type: str,
    data: dict[str, Any],
) -> dict[str, Any]:
    """Publish a tenant-scoped event. In tests Redis may be unavailable; local delivery still works."""
    payload: dict[str, Any] = {
        "channel": channel,
        "type": event_type,
        "organization_id": org_key(organization_id),
        "data": data,
        "ts": datetime.now(UTC).isoformat(),
    }
    redis = await get_redis()
    if redis is not None:
        try:
            await redis.publish(redis_channel(organization_id), json.dumps(payload, default=str))
            return payload
        except Exception:  # pragma: no cover - Redis outage should not break requests
            logger.warning("event_publish_failed", extra={"channel": channel})
    # No Redis (tests / local dev without Redis): deliver in-process only.
    deliver_local(organization_id, payload)
    return payload
