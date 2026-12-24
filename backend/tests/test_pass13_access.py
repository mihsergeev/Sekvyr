"""Второй аудит 1.2.5: перенос после отзыва доступа, журнал чтения по папкам,
имена скрытых окружений и аварийная утилита вне Linux."""

import asyncio
import io
import json
import os
import subprocess
import sys

import pytest

from app import importers
from app.api import migrate
from tests.conftest import login
from tests.test_folder_rights import PASS, _pol, _put, _setup, _user
from tests.test_machines import _logged
from tests.test_ops import breakglass, sealedfile

on_pg = pytest.mark.skipif(not os.environ.get("SEKVYR_TEST_PG"), reason="PostgreSQL")
VAULT = {"source": "vault", "url": "http://10.0.0.5:8200", "token": "t", "overwrite": True}


@pytest.fixture
def slow(monkeypatch):
    """Источник, который молчит, пока тест не разрешит ответить."""

    class Source:
        def __init__(self):
            self.asked, self.go = 0, asyncio.Event()

        async def fetch(self, url, token, *, mount, path=""):
            self.asked += 1
            await self.go.wait()
            return importers.Fetched(items=[importers.Item(path="/", name="APP", value="moved")])

        async def wait(self, times=1):
            async with asyncio.timeout(15):
                while self.asked < times:
                    await asyncio.sleep(0.02)

    source = Source()
    monkeypatch.setattr(importers, "vault_fetch", source.fetch)
    return source


@pytest.mark.parametrize("change", ["disable", "viewer", "developer", "deny", "threshold", "password"])
async def test_migration_ends_with_the_access(client, owner_headers, unsealed, slow, change):
    pid, envs = await _setup(client, owner_headers)
    prod = envs["prod"]
    uid = await _user(client, owner_headers, "lead", "maintainer")
    await _pol(client, owner_headers, uid, prod, "/", ["list", "read", "write"])
    lead = await login(client, "lead", PASS)
    job = asyncio.create_task(
        client.post("/api/migrate/apply", headers=lead, json={**VAULT, "environment_id": prod})
    )
    await slow.wait()
    if change == "deny":
        await _pol(client, owner_headers, uid, prod, "/", ["write"], allow=False)
    else:
        method, url, body = {
            "disable": ("PATCH", f"/api/users/{uid}", {"disabled": True}),
            "viewer": ("PATCH", f"/api/users/{uid}", {"role": "viewer"}),
            "developer": ("PATCH", f"/api/users/{uid}", {"role": "developer"}),
            "threshold": ("PATCH", f"/api/projects/{pid}", {"approval_min_level": 40}),
            "password": ("POST", f"/api/users/{uid}/password", {"new_password": "brand-new-pass-1"}),
        }[change]
        res = await client.request(method, url, headers=owner_headers, json=body)
        assert res.status_code in (200, 204), res.text
    slow.go.set()
    res = await asyncio.wait_for(job, 30)
    assert res.status_code in (401, 403), res.text
    values = (await client.get(f"/api/environments/{prod}/values", headers=owner_headers)).json()
    assert not [v for v in values if v["value"] == "moved"]


async def test_migration_still_works(client, owner_headers, unsealed, slow):
    _pid, envs = await _setup(client, owner_headers)
    slow.go.set()
    body = {**VAULT, "environment_id": envs["prod"]}
    seen = await client.post("/api/migrate/preview", headers=owner_headers, json=body)
    assert seen.status_code == 200 and seen.json()["total"] == 1, seen.text
    res = await client.post("/api/migrate/apply", headers=owner_headers, json=body)
    assert res.status_code == 200 and res.json()["created"] + res.json()["updated"] == 1, res.text


async def test_endless_source_is_cut(client, owner_headers, unsealed, slow, monkeypatch):
    _pid, envs = await _setup(client, owner_headers)
    monkeypatch.setattr(migrate, "FETCH_LIMIT", 0.2)
    res = await client.post(
        "/api/migrate/preview", headers=owner_headers, json={**VAULT, "environment_id": envs["prod"]}
    )
    assert res.status_code == 400 and "слишком долго" in res.text


@on_pg
async def test_source_does_not_hold_the_database(client, owner_headers, unsealed, slow):
    _pid, envs = await _setup(client, owner_headers)
    uid = await _user(client, owner_headers, "adm", "admin")
    admin = await login(client, "adm", PASS)
    pool = client._transport.app.state.engine.pool
    # Все соединения пула и еще одно сверх него.
    count = pool.size() + pool._max_overflow + 1
    jobs = [
        asyncio.create_task(
            client.post(
                "/api/migrate/preview", headers=admin, json={**VAULT, "environment_id": envs["dev"]}
            )
        )
        for _ in range(count)
    ]
    await slow.wait(count)
    # Админа отключают, не дожидаясь конца его предпросмотра.
    async with asyncio.timeout(10):
        res = await client.patch(
            f"/api/users/{uid}", headers=owner_headers, json={"disabled": True}
        )
    assert res.status_code == 200, res.text
    slow.go.set()
    assert {r.status_code for r in await asyncio.gather(*jobs)} == {401}


async def test_folder_read_shows_what_the_machine_can_take(client, owner_headers, unsealed):
    _pid, envs = await _setup(client, owner_headers)
    box = (await client.post("/api/machines", headers=owner_headers, json={"name": "srv"})).json()
    await _pol(client, owner_headers, box["id"], envs["prod"], "/", ["list", "read"], subject="machine")
    token = await client.post(
        "/api/v1/machine/token",
        json={"client_id": box["client_id"], "client_secret": box["client_secret"]},
    )
    headers = {"Authorization": "Bearer " + token.json()["access_token"]}
    query = {"project": "shop", "env": "prod"}
    empty = await client.get(
        "/api/v1/machine/secrets", headers=headers, params={**query, "folder": "/nothing"}
    )
    assert empty.json()["values"] == []
    full = await client.get(
        "/api/v1/machine/secrets", headers=headers, params={**query, "folder": "/"}
    )
    count = len(full.json()["values"])
    rows = await _logged(client, owner_headers, "machine_read")
    assert count and rows[0]["detail"] == f"ключей: 0, доступно машине: {count}, папка /nothing"


async def test_hidden_environment_is_not_named(client, owner_headers, unsealed):
    pid, envs = await _setup(client, owner_headers)
    dev, prod = envs["dev"], envs["prod"]
    uid = await _user(client, owner_headers, "rd", "developer")
    await _pol(client, owner_headers, uid, prod, "/", ["list", "read", "write"])
    reader = await login(client, "rd", PASS)
    for name in ("COPIED", "SPREAD", "MOVED"):
        await _put(client, owner_headers, dev, name, "value-of-" + name)
    await _put(client, owner_headers, prod, "MOVED", "own")
    oh = owner_headers
    for url, body in (
        (f"/api/environments/{prod}/copy-from", {"source": "dev", "name": "COPIED", "path": "/"}),
        (f"/api/environments/{dev}/spread", {"name": "SPREAD", "path": "/", "targets": [prod]}),
    ):
        res = await client.post(url, headers=oh, json=body)
        assert res.status_code == 200, res.text

    async def seen(headers):
        out = []
        for name in ("COPIED", "SPREAD"):
            rows = await client.get(
                f"/api/environments/{prod}/secret/history",
                headers=headers, params={"name": name, "path": "/"},
            )
            out.append(rows.json()[0]["comment"])
        events = (await client.get(f"/api/environments/{prod}/events", headers=headers)).json()
        return out, " | ".join(e["detail"] for e in events)

    comments, events = await seen(reader)
    assert comments == ["взято из другого окружения", "как в другом окружении"]
    assert "dev" not in events and "взято из другого окружения" in events
    comments, events = await seen(oh)
    assert comments == ["взято из dev", "как в dev"] and "взято из dev" in events

    # Перебор номеров в раскладке не называет окружение, которого не видно.
    res = await client.post(
        f"/api/environments/{prod}/spread",
        headers=reader, json={"name": "COPIED", "path": "/", "targets": [dev, 99999]},
    )
    assert res.status_code == 200 and res.json()["rows"] == []
    await _pol(client, owner_headers, uid, dev, "/", ["list"])
    res = await client.post(
        f"/api/environments/{prod}/spread",
        headers=reader, json={"name": "COPIED", "path": "/", "targets": [dev]},
    )
    assert res.json()["rows"] == [{"environment": "dev", "state": "denied"}]


async def test_hidden_environment_is_not_named_in_requests(client, owner_headers, unsealed):
    pid, envs = await _setup(client, owner_headers)
    dev, prod = envs["dev"], envs["prod"]
    res = await client.patch(
        f"/api/projects/{pid}", headers=owner_headers, json={"approval_min_level": 40}
    )
    assert res.status_code == 200, res.text
    await _put(client, owner_headers, dev, "COPIED", "v")
    for name, places in (("both", (dev, prod)), ("one", (prod,))):
        uid = await _user(client, owner_headers, name, "developer")
        for env in places:
            await _pol(client, owner_headers, uid, env, "/", ["list", "read", "write"])
    author, reader = await login(client, "both", PASS), await login(client, "one", PASS)
    res = await client.post(
        f"/api/environments/{prod}/copy-from",
        headers=author, json={"source": "dev", "name": "COPIED", "path": "/"},
    )
    assert res.status_code == 200 and res.json()["pending"], res.text
    for headers, want in ((author, "взято из dev"), (reader, "взято из другого окружения")):
        rows = (await client.get(f"/api/environments/{prod}/pending", headers=headers)).json()
        assert [row["comment"] for row in rows] == [want]


def _archive(path) -> None:
    values = [{"path": "/", "name": "KEY", "value": "ключ-🔑"}]
    data = {
        "created": "2026-12-25",
        "projects": [
            {"group": "", "slug": "demo", "environments": [{"name": "prod", "values": values}]}
        ],
    }
    out = io.BytesIO()
    sealedfile.seal(
        io.BytesIO(json.dumps(data, ensure_ascii=False).encode()), out,
        password="synthetic-pass-1", note="", kind="emergency",
    )
    path.write_bytes(out.getvalue())


def test_breakglass_env_is_utf8_in_any_locale(tmp_path):
    _archive(tmp_path / "a.sealed")
    res = subprocess.run(
        [sys.executable, breakglass.__file__, "env", str(tmp_path / "a.sealed"),
         "-/demo/prod", "--password", "synthetic-pass-1"],
        capture_output=True, env={**os.environ, "PYTHONIOENCODING": "cp1251"}, timeout=60,
    )
    assert res.returncode == 0, res.stderr
    assert res.stdout == "KEY='ключ-🔑'\n".encode()


def test_breakglass_opens_without_fchmod(tmp_path, monkeypatch):
    _archive(tmp_path / "a.sealed")
    monkeypatch.delattr(os, "fchmod", raising=False)
    monkeypatch.setattr(sys, "argv", [
        "breakglass.py", "open", str(tmp_path / "a.sealed"),
        "-o", str(tmp_path / "a.json"), "--password", "synthetic-pass-1",
    ])
    breakglass.main()
    assert json.loads((tmp_path / "a.json").read_text(encoding="utf-8"))["created"] == "2026-12-25"
