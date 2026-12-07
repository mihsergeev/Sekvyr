"""Пул соединений переживает перезапуск базы (1.1.5).

Без пинга перед выдачей каждое соединение, которое PostgreSQL закрыл при
рестарте, один раз отдавало 500: после обновления образа базы панель сыпала
ошибками, пока пул не перебирал все старые соединения.
"""

import os

import httpx
import pytest

from tests import conftest


async def test_pool_checks_connections_before_use(client: httpx.AsyncClient):
    assert client._transport.app.state.engine.pool._pre_ping is True


@pytest.mark.skipif(not conftest.PG, reason="нужен PostgreSQL: SEKVYR_TEST_PG")
async def test_requests_survive_closed_pool_connections(client: httpx.AsyncClient, owner_headers):
    assert (await client.get("/api/auth/me", headers=owner_headers)).status_code == 200
    db_name = os.environ["SEKVYR_DB_URL"].rsplit("/", 1)[1]
    # Так соединения рвет рестарт базы: сервер закрывает их, пул об этом не знает.
    await conftest._admin(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
        f"WHERE datname = '{db_name}' AND pid <> pg_backend_pid()"
    )
    for _ in range(3):
        res = await client.get("/api/auth/me", headers=owner_headers)
        assert res.status_code == 200, res.text
