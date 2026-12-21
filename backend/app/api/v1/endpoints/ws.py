from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Annotated

from fastapi import APIRouter, Depends, WebSocket, WebSocketDisconnect

from app.api.v1.deps import Principal, get_current_principal
from app.core.events import CHANNELS, QUEUE_MAXSIZE, redis_channel, subscribe_local, unsubscribe_local
from app.core.redis_client import get_redis
from app.services.realtime_service import consume_ws_ticket, issue_ws_ticket

logger = logging.getLogger("blacktrace.ws")

router = APIRouter(tags=["realtime"])

HEARTBEAT_SECONDS = 25.0


@router.post("/ws/ticket")
async def create_ws_ticket(principal: Annotated[Principal, Depends(get_current_principal)]) -> dict:
    return await issue_ws_ticket(principal)


async def _redis_forward(organization_id: str, queue: asyncio.Queue) -> None:
    redis = await get_redis()
    if redis is None:
        return
    pubsub = redis.pubsub()
    try:
        await pubsub.subscribe(redis_channel(organization_id))
        while True:
            message = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
            if message and message.get("type") == "message":
                try:
                    payload = json.loads(message["data"])
                except Exception:
                    continue
                if queue.full():
                    try:
                        queue.get_nowait()
                    except asyncio.QueueEmpty:
                        pass
                try:
                    queue.put_nowait(payload)
                except asyncio.QueueFull:
                    pass
            await asyncio.sleep(0.05)
    except asyncio.CancelledError:
        raise
    except Exception:  # pragma: no cover - Redis outage keeps WS alive via heartbeats
        logger.warning("ws_redis_forward_failed")
    finally:
        try:
            await pubsub.close()
        except Exception:
            pass


async def _heartbeat(websocket: WebSocket) -> None:
    while True:
        await asyncio.sleep(HEARTBEAT_SECONDS)
        await websocket.send_json(
            {"channel": "system", "type": "heartbeat", "ts": time.time(), "reconnect_hint": "Reconnect with a new ticket after 1s..30s backoff"}
        )


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket) -> None:
    """Tenant-scoped realtime channel, authenticated by a single-use short-lived ticket."""
    ticket = websocket.query_params.get("ticket") or ""
    info = await consume_ws_ticket(ticket)
    if info is None:
        # Accept then close with a dedicated auth code so clients can show a clear error.
        await websocket.accept()
        await websocket.close(code=4401, reason="Invalid or expired ticket")
        return

    await websocket.accept()
    organization_id = str(info["organization_id"])
    queue = subscribe_local(organization_id)
    channels: set[str] = set(CHANNELS)
    inbox: asyncio.Queue = asyncio.Queue()
    reader_task: asyncio.Task | None = None
    heartbeat_task: asyncio.Task | None = None
    forward_task: asyncio.Task | None = None

    async def reader() -> None:
        try:
            while True:
                data = await websocket.receive_json()
                await inbox.put(data)
        except WebSocketDisconnect:
            await inbox.put({"action": "__disconnect__"})
        except Exception:
            await inbox.put({"action": "__disconnect__"})

    try:
        await websocket.send_json(
            {
                "channel": "system",
                "type": "connected",
                "organization_id": organization_id,
                "channels": sorted(CHANNELS),
                "heartbeat_seconds": HEARTBEAT_SECONDS,
                "reconnect_hint": "Reconnect with a fresh ticket; use exponential backoff 1s..30s.",
            }
        )
        reader_task = asyncio.create_task(reader())
        heartbeat_task = asyncio.create_task(_heartbeat(websocket))
        forward_task = asyncio.create_task(_redis_forward(organization_id, queue))
        disconnected = False
        while not disconnected:
            while not inbox.empty():
                message = inbox.get_nowait()
                action = message.get("action") if isinstance(message, dict) else None
                if action == "__disconnect__":
                    disconnected = True
                    break
                if action == "ping":
                    await websocket.send_json({"channel": "system", "type": "pong", "ts": time.time()})
                elif action == "subscribe":
                    requested = message.get("channels") or []
                    channels = {c for c in requested if c in CHANNELS} or set(CHANNELS)
                    await websocket.send_json({"channel": "system", "type": "subscribed", "channels": sorted(channels)})
                elif action == "unsubscribe":
                    channels = set()
                    await websocket.send_json({"channel": "system", "type": "subscribed", "channels": []})
                else:
                    await websocket.send_json({"channel": "system", "type": "error", "detail": "Unknown action"})
            if disconnected:
                break
            try:
                item = await asyncio.wait_for(queue.get(), timeout=0.5)
            except asyncio.TimeoutError:
                continue
            if queue.qsize() > (QUEUE_MAXSIZE * 3) // 4:
                # Backpressure hint: tell the client to resync via REST instead of buffering forever.
                await websocket.send_json(
                    {"channel": "system", "type": "resync", "reason": "backpressure", "reconnect_hint": "Refetch latest state via REST."}
                )
            if item.get("channel") in channels:
                await websocket.send_json(item)
    except WebSocketDisconnect:
        pass
    finally:
        unsubscribe_local(organization_id, queue)
        for task in (reader_task, heartbeat_task, forward_task):
            if task is not None:
                task.cancel()
        try:
            await websocket.close(code=1000)
        except Exception:
            pass
