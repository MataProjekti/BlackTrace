from __future__ import annotations

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_health_ok(app_client: AsyncClient) -> None:
    response = await app_client.get("/health")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert "request_id" in body
    assert response.headers["x-request-id"]


@pytest.mark.asyncio
async def test_ready_without_database_is_503(app_client: AsyncClient) -> None:
    response = await app_client.get("/ready")

    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "unavailable"
    assert body["database"] == "disconnected"


@pytest.mark.asyncio
async def test_versioned_health_routes(app_client: AsyncClient) -> None:
    health = await app_client.get("/api/v1/health")
    ready = await app_client.get("/api/v1/ready")

    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert ready.status_code == 503
