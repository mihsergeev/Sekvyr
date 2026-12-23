"""Массовые операции идут пачкой (1.2.5): число запросов не растет с числом ключей.

На 1.2.4 каждый ключ стоил 8-13 запросов, и импорт, копия окружения,
восстановление снимка и аварийный архив на 3000 ключей шли больше минуты.
"""

import httpx
import pytest
from sqlalchemy import event

from app import importers, lint_watch
from tests.conftest import OWNER_PASSWORD
from tests.test_pass8b_backend import _child, _project

FEW, MANY = 10, 150


class Queries:
    def __init__(self, client) -> None:
        self.engine = client._transport.app.state.engine.sync_engine  # noqa: SLF001
        self.count = 0

    def _note(self, *_args) -> None:
        self.count += 1

    def __enter__(self) -> "Queries":
        event.listen(self.engine, "before_cursor_execute", self._note)
        return self

    def __exit__(self, *_exc) -> None:
        event.remove(self.engine, "before_cursor_execute", self._note)


def _file(count: int, mark: str) -> str:
    return "".join(f"KEY_{n:04d}={mark}-{n}\n" for n in range(count))


async def _import(client, h, env, count, mark="v", overwrite=False):
    res = await client.post(
        f"/api/environments/{env}/import", headers=h,
        json={"text": _file(count, mark), "overwrite": overwrite},
    )
    assert res.status_code == 200, res.text
    return res.json()


async def _values(client, h, env) -> list[str]:
    res = await client.get(f"/api/environments/{env}/values", headers=h)
    assert res.status_code == 200, res.text
    return [r["value"] for r in res.json()]


async def _run_import(client, h, pid, env, count, monkeypatch):
    with Queries(client) as spent:
        done = await _import(client, h, env, count, "w", overwrite=True)
    assert done == {"created": 0, "updated": count, "skipped": []}
    return spent.count


async def _run_import_new(client, h, pid, env, count, monkeypatch):
    with Queries(client) as spent:
        res = await client.post(
            f"/api/environments/{env}/import", headers=h,
            json={"text": _file(count, "p").replace("KEY_", "NEW_")},
        )
    assert res.json() == {"created": count, "updated": 0, "skipped": []}
    return spent.count


async def _run_restore(client, h, pid, env, count, monkeypatch):
    snap = await client.post(f"/api/environments/{env}/snapshots", headers=h, json={"name": "s"})
    await _import(client, h, env, count, "w", overwrite=True)
    with Queries(client) as spent:
        res = await client.post(f"/api/environments/{env}/snapshots/{snap.json()['id']}/restore", headers=h)
    assert res.json() == {"restored": count, "removed": 0}
    assert await _values(client, h, env) == [f"v-{n}" for n in range(count)]
    return spent.count


async def _run_copy(client, h, pid, env, count, monkeypatch):
    with Queries(client) as spent:
        res = await client.post(
            f"/api/projects/{pid}/environments", headers=h, json={"name": "copy", "copy_from": env}
        )
    assert res.status_code == 201 and res.json()["copied"] == count, res.text
    assert await _values(client, h, res.json()["id"]) == [f"v-{n}" for n in range(count)]
    return spent.count


async def _run_archive(client, h, pid, env, count, monkeypatch):
    await _child(client, h, pid, "kid", env)
    with Queries(client) as spent:
        res = await client.post(
            "/api/ops/emergency", headers=h,
            json={"password": "архивный-пароль-1", "login_password": OWNER_PASSWORD},
        )
    assert res.status_code == 200, res.text
    log = (await client.get("/api/audit", headers=h, params={"action": "emergency_archive"})).json()["entries"]
    assert log[0]["detail"] == f"проектов 1, окружений 2, значений {count * 2}"
    return spent.count


async def _run_lint(client, h, pid, env, count, monkeypatch):
    app = client._transport.app  # noqa: SLF001
    async with app.state.session_factory() as session:
        with Queries(client) as spent:
            await lint_watch._collect(session, app.state.sealbox)  # noqa: SLF001
    return spent.count


def _source(monkeypatch, count):
    async def fetch(*_args, **_kwargs):
        # Одинаковые, другие и новые ключи вперемешку.
        return importers.Fetched(
            items=[
                importers.Item(path="/", name=f"KEY_{n + count // 3:04d}", value=f"v-{n + count // 3}" if n % 2 else "other")
                for n in range(count)
            ]
        )

    monkeypatch.setattr(importers, "vault_fetch", fetch)
    return {"source": "vault", "url": "https://93.184.216.34", "token": "t"}


async def _run_preview(client, h, pid, env, count, monkeypatch):
    body = _source(monkeypatch, count)
    with Queries(client) as spent:
        res = await client.post("/api/migrate/preview", headers=h, json={**body, "environment_id": env})
    assert res.status_code == 200, res.text
    new = count // 3
    assert res.json()["create"] == new and res.json()["same"] + res.json()["update"] == count - new
    return spent.count


async def _run_apply(client, h, pid, env, count, monkeypatch):
    body = _source(monkeypatch, count)
    with Queries(client) as spent:
        res = await client.post(
            "/api/migrate/apply", headers=h, json={**body, "environment_id": env, "overwrite": True}
        )
    assert res.status_code == 200, res.text
    assert res.json()["created"] == count // 3 and not res.json()["skipped"]
    return spent.count


@pytest.mark.parametrize(
    "run",
    [_run_import, _run_import_new, _run_restore, _run_copy, _run_archive, _run_lint, _run_preview, _run_apply],
)
async def test_queries_do_not_grow_with_keys(client: httpx.AsyncClient, owner_headers, unsealed, monkeypatch, run):
    spent = []
    for slug, count in (("few", FEW), ("many", MANY)):
        pid, envs = await _project(client, owner_headers, slug=slug, envs=("base",))
        await _import(client, owner_headers, envs["base"], count)
        spent.append(await run(client, owner_headers, pid, envs["base"], count, monkeypatch))
        if run in (_run_archive, _run_lint):
            # Эти обходят всю панель: в счете должен быть один проект.
            res = await client.delete(f"/api/projects/{pid}", headers=owner_headers, params={"confirm": slug})
            assert res.status_code == 204, res.text
    few, many = spent
    allowed = few + 3
    if client._transport.app.state.engine.dialect.name == "sqlite":  # noqa: SLF001
        # Для SQLite SQLAlchemy вставляет новые строки по одной: ключ и версия.
        # Это всё, что может расти; раньше росло на 8-13 запросов с ключа.
        allowed += 2 * (MANY - FEW)
    assert many <= allowed, spent


async def test_one_broken_value_does_not_cost_the_archive_the_rest(client: httpx.AsyncClient, owner_headers, unsealed):
    """Пачка ведет себя как чтение по одному: битый ключ назван, остальные целы."""
    from app import emergency, secrets_store

    h = owner_headers
    pid, envs = await _project(client, h, envs=("base",))
    await _import(client, h, envs["base"], 5)
    await _child(client, h, pid, "kid", envs["base"])
    app = client._transport.app  # noqa: SLF001
    async with app.state.session_factory() as s:
        secret = await secrets_store.get_secret(s, envs["base"], "/", "KEY_0002")
        version = await secrets_store.current_version(s, secret)
        version.ciphertext = ("B" if version.ciphertext[0] == "A" else "A") + version.ciphertext[1:]
        await s.commit()
    async with app.state.session_factory() as s:
        archive = await emergency.collect(s, app.state.sealbox)
    for env in archive["projects"][0]["environments"]:
        assert env["unreadable"] == ["/:KEY_0002"]
        assert [v["value"] for v in env["values"]] == ["v-0", "v-1", "v-3", "v-4"]
        assert {v["from"] for v in env["values"]} == {"" if env["name"] == "base" else "base"}
