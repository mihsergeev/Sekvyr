"""Third review of the panel: regressions for the confirmed findings."""
import asyncio
import re
import time
import types
from pathlib import Path

import httpx
import pytest

from app import alerts, audit_ship, e2e2, importers
from app.api import branding

from tests.test_machines import _grant, _machine, _token

ROOT = Path(__file__).resolve().parents[2]
SOURCE = {"source": "vault", "url": "http://10.0.0.5:8200", "token": "t"}


def source(monkeypatch, handler):
    monkeypatch.setattr(importers, "_client", lambda verify_tls=True: httpx.AsyncClient(
        transport=httpx.MockTransport(handler), follow_redirects=False))


def test_logo_check_is_linear():
    started = time.perf_counter()
    assert branding._SVG_BAD.search(b"<svg attributeName=" + b" " * 400_000 + b"x") is None
    assert branding._SVG_BAD.search(b"<svg attributeName" + b" " * 400_000 + b"x") is None
    assert time.perf_counter() - started < 5
    for bad in (b'attributeName="href"', b"attributeName = 'xlink:href'", b"attributeName=\n href"):
        assert branding._SVG_BAD.search(b"<animate " + bad + b">"), bad


async def test_folder_from_a_machine_is_plain_in_the_log(client, owner_headers, env_id):
    machine = await _machine(client, owner_headers)
    assert (await _grant(client, owner_headers, machine["id"], env_id)).status_code == 201
    head = {"Authorization": f"Bearer {await _token(client, machine)}"}
    answer = await client.get("/api/v1/machine/secrets", headers=head, params={
        "project": "billing", "env": "prod", "folder": "/x\nowner logged in\u202e\u200b"})
    assert answer.status_code == 200
    rows = (await client.get("/api/audit", headers=owner_headers)).json()["entries"]
    details = [row["detail"] for row in rows if "папка" in row["detail"]]
    assert details and not any(ch in detail for detail in details for ch in "\n\u202e\u200b")


@pytest.mark.parametrize("code", [200, 403])
async def test_deeply_nested_source_answer_is_a_plain_refusal(client, owner_headers, env_id, monkeypatch, code):
    source(monkeypatch, lambda _req: httpx.Response(code, content=b"[" * 200_000 + b"]" * 200_000))
    answer = await client.post("/api/migrate/preview", headers=owner_headers, json={**SOURCE, "environment_id": env_id})
    assert answer.status_code == 400


async def test_vault_total_size_is_bounded(client, owner_headers, env_id, monkeypatch):
    reads = []

    def handler(req):
        if req.method == "LIST":
            return httpx.Response(200, json={"data": {"keys": [f"s{i}" for i in range(30)]}})
        reads.append(req.url.path)
        return httpx.Response(200, json={"data": {"data": {"K": "a" * 400_000}}})

    source(monkeypatch, handler)
    monkeypatch.setattr(importers, "MAX_BYTES", 2**20)
    answer = await client.post("/api/migrate/preview", headers=owner_headers, json={**SOURCE, "environment_id": env_id})
    assert answer.status_code == 400 and "сузьте путь" in answer.json()["detail"]
    assert len(reads) == 3


@pytest.mark.parametrize("link", ["", "https://panel.example.invalid"])
async def test_telegram_text_fits_its_limit(monkeypatch, link):
    sent = []

    class Http:
        def __init__(self, **_):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return None

        async def post(self, _url, json):
            sent.append(json["text"])
            return httpx.Response(200, request=httpx.Request("POST", "https://example.invalid"))

    monkeypatch.setattr(alerts.httpx, "AsyncClient", Http)
    cfg = {"telegram_token": "1:t", "telegram_chat": "1"}
    for text in ("короткий", "я" * 5000, "\U0001f525" * 3000, "x" + "\U0001f525" * 3000):
        assert await alerts.send(cfg, text, link) == []
    assert sent[0] == "короткий"
    for text in sent[1:]:
        assert text.endswith("…") and len(text.encode("utf-16-le")) // 2 <= 4096


async def test_broken_log_copy_is_reported_once_the_channel_is_back(monkeypatch):
    calls, told = {"n": 0}, []

    async def ship(*_a):
        calls["n"] += 1
        raise httpx.ConnectError("down")

    async def later(_f, text):
        told.append(text)
        return len(told) > 1 and calls["n"] > 1  # the channel is down the first time too

    async def sleep(_s):
        if calls["n"] >= 5:
            raise asyncio.CancelledError
    monkeypatch.setattr(audit_ship, "ship_once", ship)
    monkeypatch.setattr(audit_ship.alerts, "notify_later", later)
    monkeypatch.setattr(audit_ship, "asyncio", types.SimpleNamespace(CancelledError=asyncio.CancelledError, sleep=sleep))
    with pytest.raises(asyncio.CancelledError):
        await audit_ship.run(None, types.SimpleNamespace(panel_url="", audit_ship_interval=5))
    assert len(told) == 2


def test_nginx_lets_a_full_e2e2_envelope_through():
    conf = (ROOT / "frontend" / "nginx.conf").read_text(encoding="utf-8")
    block = re.search(r"location /api/e2e2/ \{(.*?)\}", conf, re.S).group(1)
    limit = int(re.search(r"client_max_body_size (\d+)m;", block).group(1)) * 2**20
    assert limit > e2e2.MAX_ENVELOPE
    assert "proxy_pass $sekvyr_backend$request_uri;" in block and "set $sekvyr_backend " in block
