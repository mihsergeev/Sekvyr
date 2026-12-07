"""Находки аудита 1.1.4: кеш ответов, выход, журнал отказов, адрес панели,
повтор кластера, запечатанные файлы, логин в журнале и действия админа."""

import base64
import io
import json
import struct
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select

from app import emergency, sealedfile
from app.api import machine as machine_api
from app.models import AuditLog
from tests.conftest import login
from tests.pass11_helpers import _capture_alerts
from tests.test_agent_files import _agent_dir
from tests.test_kubernetes import AUDIENCE, ISSUER, _keypair

ADMIN_PASSWORD = "admin-fixture-2026"


async def _audit(client, action: str) -> list[AuditLog]:
    async with client._transport.app.state.session_factory() as session:
        return list(await session.scalars(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id)))


async def test_api_answers_are_not_cached(client: httpx.AsyncClient, owner_headers):
    res = await client.get("/api/auth/me", headers=owner_headers)
    assert res.status_code == 200
    assert res.headers["cache-control"] == "no-store"
    # Отказ тоже: в нем бывает имя чужого ключа.
    res = await client.get("/api/auth/me")
    assert res.status_code == 401
    assert res.headers["cache-control"] == "no-store"


async def test_logout_revokes_the_token(client: httpx.AsyncClient, owner_headers):
    assert (await client.get("/api/auth/me", headers=owner_headers)).status_code == 200
    res = await client.post("/api/auth/logout", headers=owner_headers)
    assert res.status_code == 204, res.text
    assert (await client.get("/api/auth/me", headers=owner_headers)).status_code == 401
    # Повторный выход тем же токеном - просто 401, без 500.
    assert (await client.post("/api/auth/logout", headers=owner_headers)).status_code == 401


async def test_unknown_machine_denials_have_a_journal_ceiling(client: httpx.AsyncClient, monkeypatch):
    monkeypatch.setattr(machine_api._UNKNOWN_DENIALS, "limit", 2)
    pair = base64.b64encode(b"nobody:wrong-secret").decode()

    async def deny() -> None:
        res = await client.get(
            "/api/v1/machine/secrets",
            headers={"Authorization": "Basic " + pair},
            params={"project": "billing", "env": "prod"},
        )
        assert res.status_code == 401, res.text

    for _ in range(4):
        await deny()
    assert len(await _audit(client, "machine_denied")) == 2

    # Окно открылось снова: первая строка говорит, сколько пропущено.
    machine_api._UNKNOWN_DENIALS.started = datetime.now(timezone.utc) - timedelta(hours=1)
    await deny()
    rows = await _audit(client, "machine_denied")
    assert len(rows) == 3
    assert rows[-1].detail == "до этого не записано отказов: 2"


async def test_install_script_refuses_a_forged_host(client: httpx.AsyncClient, tmp_path, monkeypatch):
    _agent_dir(tmp_path, monkeypatch)
    res = await client.get("/api/v1/machine/install.sh", headers={"Host": 'evil"$(id)'})
    assert res.status_code == 400, res.text
    assert "SEKVYR_PANEL_URL" in res.text and "$(id)" not in res.text
    # Обычный адрес по-прежнему вписывается.
    res = await client.get("/api/v1/machine/install.sh")
    assert res.status_code == 200
    assert 'PANEL="${SEKVYR_URL:-http://test}"' in res.text


async def test_the_same_cluster_cannot_be_added_twice(client: httpx.AsyncClient, owner_headers):
    _pem, jwks = _keypair()
    body = {"name": "cluster-a", "issuer": ISSUER, "audience": AUDIENCE, "jwks": jwks}
    assert (await client.post("/api/machines/clusters", headers=owner_headers, json=body)).status_code == 201
    again = await client.post("/api/machines/clusters", headers=owner_headers, json={**body, "name": "cluster-b"})
    assert again.status_code == 409, again.text
    assert "cluster-a" in again.json()["detail"]
    # Другой ключ с тем же kid - другой кластер.
    _pem, other = _keypair()
    res = await client.post(
        "/api/machines/clusters", headers=owner_headers, json={**body, "name": "cluster-c", "jwks": other}
    )
    assert res.status_code == 201, res.text


def _sealed(**kwargs) -> bytes:
    out = io.BytesIO()
    sealedfile.seal(io.BytesIO(b"x" * 100), out, **kwargs)
    return out.getvalue()


def _with_header(blob: bytes, **changes) -> bytes:
    line, rest = blob.split(b"\n", 1)
    head = json.loads(line[len(sealedfile.MAGIC) :].decode())
    head.update(changes)
    return (sealedfile.MAGIC + " " + json.dumps(head, sort_keys=True) + "\n").encode() + rest


@pytest.mark.parametrize("changes", [{"n": 1 << 30}, {"n": 3 << 14}, {"r": 64}, {"p": 16}])
def test_sealed_file_header_cannot_demand_huge_scrypt(changes):
    blob = _with_header(_sealed(password="sealed-fixture-password"), **changes)
    with pytest.raises(sealedfile.SealedError):
        sealedfile.unseal(io.BytesIO(blob), io.BytesIO(), password="sealed-fixture-password")


def test_sealed_file_chunk_cannot_exceed_the_header():
    key = b"k" * sealedfile.KEY_SIZE
    blob = _sealed(key=key)
    line, rest = blob.split(b"\n", 1)
    forged = line + b"\n" + struct.pack(">I", 0xFFFFFFF0) + rest[4:]
    with pytest.raises(sealedfile.SealedError, match="длиннее"):
        sealedfile.unseal(io.BytesIO(forged), io.BytesIO(), key=key)
    # Целый файл открывается как раньше.
    out = io.BytesIO()
    sealedfile.unseal(io.BytesIO(blob), out, key=key)
    assert out.getvalue() == b"x" * 100


def test_emergency_archive_uses_the_stronger_kdf():
    blob = emergency.pack({"projects": []}, "archive-fixture-password")
    head = json.loads(blob.split(b"\n", 1)[0][len(sealedfile.MAGIC) :].decode())
    assert head["n"] == emergency.ARCHIVE_SCRYPT_N == 1 << 17
    out = io.BytesIO()
    sealedfile.unseal(io.BytesIO(blob), out, password="archive-fixture-password")
    assert json.loads(out.getvalue()) == {"projects": []}


async def test_unknown_login_is_not_written_as_typed(client: httpx.AsyncClient):
    typed = "Looks-Like-A-Password-2026"
    res = await client.post("/api/auth/login", json={"username": typed, "password": "nope-nope-nope"})
    assert res.status_code == 401
    actors = [row.actor for row in await _audit(client, "login_failed")]
    assert actors and typed not in actors
    assert all(actor.startswith("?") and len(actor) == 9 for actor in actors)

    # Существующая учетка пишется по имени, как раньше.
    await client.post("/api/auth/login", json={"username": "owner", "password": "nope-nope-nope"})
    assert "owner" in [row.actor for row in await _audit(client, "login_failed")]


async def test_admin_grants_reach_the_owner(client: httpx.AsyncClient, owner_headers, monkeypatch):
    sent = _capture_alerts(monkeypatch)
    created = await client.post(
        "/api/users",
        headers=owner_headers,
        json={"username": "panel-admin", "password": ADMIN_PASSWORD, "role": "admin"},
    )
    assert created.status_code == 201, created.text
    assert sent == []  # владелец о своих действиях не оповещается
    admin = await login(client, "panel-admin", ADMIN_PASSWORD)

    res = await client.post(
        "/api/users",
        headers=admin,
        json={"username": "svc-x", "password": "member-pass-2026", "role": "maintainer"},
    )
    assert res.status_code == 201, res.text
    assert any("panel-admin" in text and "svc-x" in text for text in sent), sent


@pytest.mark.parametrize("route", ["token", "basic"])
async def test_client_id_with_a_nul_is_an_ordinary_refusal(client: httpx.AsyncClient, route):
    # Postgres не принимает нулевой символ в запросе: раньше это давало 400
    # без строки в журнале вместо обычного отказа.
    client_id = "web" + chr(0) + "forged"
    if route == "token":
        res = await client.post("/api/v1/machine/token", json={"client_id": client_id, "client_secret": "x"})
    else:
        pair = base64.b64encode(f"{client_id}:x".encode()).decode()
        res = await client.get(
            "/api/v1/machine/secrets",
            headers={"Authorization": "Basic " + pair},
            params={"project": "billing", "env": "prod"},
        )
    assert res.status_code == 401, res.text
    assert await _audit(client, "machine_denied")
