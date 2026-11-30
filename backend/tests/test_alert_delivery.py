"""Состояние канала оповещений для пульса и стража.

Вебхук не проверить, не послав сообщения, поэтому о нем судим по последней
настоящей отправке. Раньше при одном вебхуке пульс всегда писал "неизвестно",
и мертвый приемник не замечал никто: ни панель, ни сторож.
"""

import asyncio
import socket

import httpx
import pytest

from app import alerts, heartbeat


@pytest.fixture(autouse=True)
def fresh_state(monkeypatch):
    monkeypatch.setattr(alerts, "last_delivery", None)


def _transport(monkeypatch, status: int):
    original = httpx.AsyncClient
    received = []

    async def resolve(host, port, *, type):
        assert host == "hooks.example"
        return [(socket.AF_INET, type, socket.IPPROTO_TCP, "", ("8.8.8.8", port))]

    def handler(request):
        received.append(request)
        return httpx.Response(status)

    def fake(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return original(*args, **kwargs)

    monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", resolve)
    monkeypatch.setattr(alerts.httpx, "AsyncClient", fake)
    return received


async def test_failed_webhook_marks_the_channel_broken(monkeypatch):
    _transport(monkeypatch, 502)
    errors = await alerts.send({"webhook": "https://hooks.example/x"}, "проверка")
    assert errors and errors[0].startswith("Вебхук")
    assert alerts.last_delivery is False
    # Telegram не настроен (getMe проверять нечего), но канал все равно сломан.
    assert heartbeat.channel_state(-1) == 0


async def test_delivered_webhook_marks_the_channel_alive(monkeypatch):
    received = _transport(monkeypatch, 200)
    assert await alerts.send({"webhook": "https://hooks.example:8443/x?k=value"}, "проверка") == []
    [request] = received
    assert request.url == httpx.URL("https://8.8.8.8:8443/x?k=value")
    assert request.headers["host"] == "hooks.example:8443"
    assert request.extensions["sni_hostname"] == "hooks.example"
    assert alerts.last_delivery is True
    assert heartbeat.channel_state(-1) == 1


def test_channel_state_combinations(monkeypatch):
    assert heartbeat.channel_state(-1) == -1  # ничего не известно
    assert heartbeat.channel_state(1) == 1
    assert heartbeat.channel_state(0) == 0
    monkeypatch.setattr(alerts, "last_delivery", False)
    # Telegram отвечает на getMe, но настоящая отправка куда-то не дошла.
    assert heartbeat.channel_state(1) == 0


@pytest.mark.parametrize("mirror, expected_host", [("", "api.telegram.org"), ("https://telegram.example", "telegram.example")])
async def test_telegram_sends_to_configured_server(monkeypatch, mirror, expected_host):
    received = _transport(monkeypatch, 200)
    monkeypatch.setattr(alerts.get_settings(), "alert_telegram_api", mirror)
    config = {"telegram_token": "12345:test-token", "telegram_chat": "1234"}
    assert await alerts.send(config, "проверка") == []
    [request] = received
    assert request.url.host == expected_host
    assert request.url.path.endswith("/sendMessage")
    monkeypatch.setattr(alerts, "last_delivery", True)
    assert heartbeat.channel_state(0) == 0
