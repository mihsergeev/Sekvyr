"""Второй аудит 1.2.5: удаление унаследованного ключа без своего значения,
порядок блокировок и число запросов у списков."""

import asyncio

import pytest

from app import audit, secrets_store
from app.api import secrets as secrets_api
from tests.conftest import login
from tests.pass11_helpers import PASS, _policy, _user
from tests.test_pass8b_backend import _child
from tests.test_pass8b_backend import _project as _made
from tests.test_pass12_data_batch import Queries, _import, _values
from tests.test_pass13_access import on_pg


@pytest.mark.parametrize("rejected", [False, True])
async def test_inherited_key_without_own_value_is_not_deleted(client, owner_headers, unsealed, rejected):
    h = owner_headers
    pid, base = await _project(client, h)
    await _import(client, h, base, 1, "parent")
    kid = await _child(client, h, pid, "kid", base)
    await client.patch(f"/api/projects/{pid}", headers=h, json={"approval_min_level": 30})
    uid = await _user(client, h, "dev", "developer")
    await _policy(
        client, h, subject_type="user", subject_id=uid, project_id=pid, actions=["list", "read", "write"]
    )
    dev = await login(client, "dev", PASS)
    key = {"name": "KEY_0000", "path": "/"}
    put = await client.put(f"/api/environments/{kid}/secrets", headers=dev, json={**key, "value": "new"})
    assert put.json()["pending"] is True
    if rejected:
        res = await client.post(
            f"/api/environments/{kid}/secret/reject", headers=h, json={**key, "version": put.json()["version"]}
        )
        assert res.status_code == 204, res.text

    res = await client.delete(f"/api/environments/{kid}/secret", headers=h, params=key)
    assert res.status_code == 404
    assert await _values(client, h, kid) == ["parent-0"]
    waiting = (await client.get(f"/api/environments/{kid}/pending", headers=h)).json()
    assert len(waiting) == (0 if rejected else 1)


async def test_rename_everywhere_leaves_an_environment_created_meanwhile(
    client, owner_headers, unsealed, monkeypatch
):
    """Соседи берутся из заблокированных заранее, а не выбираются второй раз."""
    h = owner_headers
    pid, env = await _project(client, h)
    await _import(client, h, env, 1)
    twin = await _child(client, h, pid, "twin", None)
    await _import(client, h, twin, 1)
    late = await _child(client, h, pid, "late", None)
    await _import(client, h, late, 1)
    real = secrets_api.select

    # "late" появилось между двумя выборками: первой его еще не видно.
    def select(*what):
        query = real(*what)
        if len(what) == 1 and what[0] is secrets_api.Environment.id:
            return query.where(secrets_api.Environment.id != late)
        return query

    monkeypatch.setattr(secrets_api, "select", select)
    res = await client.post(
        f"/api/environments/{env}/secret/rename", headers=h,
        json={"name": "KEY_0000", "path": "/", "new_name": "MOVED", "new_path": "/", "everywhere": True},
    )
    monkeypatch.undo()
    assert res.status_code == 200, res.text
    names = {}
    for where in (env, twin, late):
        rows = (await client.get(f"/api/environments/{where}/secrets", headers=h)).json()
        names[where] = [row["name"] for row in rows]
    assert names == {env: ["MOVED"], twin: ["MOVED"], late: ["KEY_0000"]}


@on_pg
async def test_copy_does_not_hold_the_audit_log(client, owner_headers, unsealed, monkeypatch):
    h = owner_headers
    pid, env = await _project(client, h)
    _, other = await _project(client, h, "other")
    await _import(client, h, env, 1)
    copying, go = asyncio.Event(), asyncio.Event()
    real = secrets_store.set_values

    async def slow(*args, **kwargs):
        if kwargs.get("comment", "").startswith("копия из"):
            copying.set()
            await go.wait()
        return await real(*args, **kwargs)

    monkeypatch.setattr(secrets_store, "set_values", slow)
    job = asyncio.create_task(
        client.post(f"/api/projects/{pid}/environments", headers=h, json={"name": "copy", "copy_from": env})
    )
    async with asyncio.timeout(30):
        await copying.wait()
        await _import(client, h, other, 1)
        go.set()
        assert (await job).json()["copied"] == 1
    log = (await client.get("/api/audit", headers=h)).json()["entries"]
    assert [row["action"] for row in log[:2]] == ["env_copied", "environment_created"]
    app = client._transport.app  # noqa: SLF001
    async with app.state.session_factory() as session:
        assert (await audit.verify(session))[0]


async def _family(client, h, slug, keys) -> int:
    pid, base = await _project(client, h, slug)
    await _import(client, h, base, keys, slug)
    for n in range(2):
        await _child(client, h, pid, f"kid-{n}", base)
    return base


async def _spent(client, h, base, keys) -> dict[str, int]:
    out = {}
    for name, params in (("missing", {}), ("idle", {}), ("same", {"name": "KEY_0000", "path": "/"})):
        with Queries(client) as spent:
            res = await client.get(f"/api/environments/{base}/{name}", headers=h, params=params)
        assert res.status_code == 200, res.text
        out[name] = spent.count
        if name == "idle":
            assert len(res.json()["rows"]) == keys
            assert all(row["updated_at"] for row in res.json()["rows"])
        if name == "same":
            assert len(res.json()) == 2
    return out


async def test_lists_read_the_shared_parent_once(client, owner_headers, unsealed):
    # Пачка версий - 500 ключей: обе величины внутри одной пачки.
    few = await _family(client, owner_headers, "few", 5)
    many = await _family(client, owner_headers, "many", 200)
    assert await _spent(client, owner_headers, many, 200) == await _spent(client, owner_headers, few, 5)


async def _project(client, h, slug="shop"):
    pid, envs = await _made(client, h, slug, envs=("dev",))
    return pid, envs["dev"]


async def test_idle_counts_reads_through_children(client, owner_headers, unsealed):
    h = owner_headers
    pid, base = await _project(client, h)
    await _import(client, h, base, 3)
    kid = await _child(client, h, pid, "kid", base)
    own = {"name": "KEY_0001", "path": "/"}
    await client.put(f"/api/environments/{kid}/secrets", headers=h, json={**own, "value": "x"})
    for name in ("KEY_0000", "KEY_0001"):
        res = await client.get(f"/api/environments/{kid}/secret", headers=h, params={"name": name, "path": "/"})
        assert res.status_code == 200
    rows = (await client.get(f"/api/environments/{base}/idle", headers=h)).json()["rows"]
    # KEY_0001 в наследнике свой: его чтение ключ родителя не касается.
    assert [row["name"] for row in rows] == ["KEY_0001", "KEY_0002"]


async def test_server_list_reads_rights_once(client, owner_headers, unsealed):
    h = owner_headers
    pid, env = await _project(client, h)
    counts, seen = [], []
    for total in (2, 12):
        while len(seen) < total:
            made = await client.post("/api/machines", headers=h, json={"name": f"web-{len(seen):02d}"})
            assert made.status_code == 201, made.text
            seen.append(made.json()["id"])
            await _policy(
                client, h, subject_type="machine", subject_id=seen[-1], project_id=pid,
                environment_id=env, actions=["list", "read"],
            )
        with Queries(client) as spent:
            rows = (await client.get("/api/machines", headers=h)).json()
        counts.append(spent.count)
        assert len(rows) == total and len({row["environments"][0] for row in rows}) == 1
        assert not any(row["stalled"] for row in rows)
    assert counts[0] == counts[1]
