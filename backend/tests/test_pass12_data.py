"""Целостность данных (1.2.5): снимки, имена, импорт, сводка, журнал, health."""

import asyncio
import random
import re
import time
from pathlib import Path

import httpx
import pytest
from sqlalchemy import event, select, text

from app import alerts, fleet_watch, secrets_store
from app.api import health
from app.models import Secret, SecretVersion
from tests.conftest import login
from tests.pass11_helpers import _factory, _policy, _threshold
from tests.test_pass8b_backend import PASS, _child, _pol, _project, _put, _user, _value
from tests.test_pass8c_backend import _delete, _rename
from tests.test_pass11_digest import _last_week_done


async def _snap(client, h, env, name="до") -> int:
    res = await client.post(f"/api/environments/{env}/snapshots", headers=h, json={"name": name})
    assert res.status_code == 201, res.text
    return res.json()["id"]


async def _values(client, h, env) -> dict[str, str]:
    res = await client.get(f"/api/environments/{env}/values", headers=h)
    assert res.status_code == 200, res.text
    return {f"{r['path']}:{r['name']}": r["value"] for r in res.json()}


async def _plan(client, h, env, sid) -> list[tuple[str, str]]:
    res = await client.get(f"/api/environments/{env}/snapshots/{sid}/plan", headers=h)
    assert res.status_code == 200, res.text
    return [(r["name"], r["action"]) for r in res.json()]


async def _restore(client, h, env, sid) -> dict:
    res = await client.post(f"/api/environments/{env}/snapshots/{sid}/restore", headers=h)
    assert res.status_code == 200, res.text
    return res.json()


async def _history(client, h, env, name, path="/") -> list[dict]:
    res = await client.get(
        f"/api/environments/{env}/secret/history", headers=h, params={"name": name, "path": path}
    )
    assert res.status_code == 200, res.text
    return res.json()


async def _rows_are_sound(client) -> None:
    """Строки и действующие версии стоят на одном месте, временных имен нет."""
    async with _factory(client)() as s:
        for secret in await s.scalars(select(Secret)):
            assert "\x01" not in secret.name
            version = await secrets_store.current_version(s, secret)
            if version is not None:
                assert (version.path_at, version.name_at) == (secret.path, secret.name)
                assert version.version == secret.current_version
        for name in await s.scalars(select(SecretVersion.name_at)):
            assert "\x01" not in name


# --- 1. снимок возвращает и имена


async def test_restore_after_swapped_names(client: httpx.AsyncClient, owner_headers, env_id):
    h = owner_headers
    await _put(client, h, env_id, "X", "a")
    await _put(client, h, env_id, "Y", "b")
    sid = await _snap(client, h, env_id)
    before = await _values(client, h, env_id)
    await _rename(client, h, env_id, "/", "X", "/", "T")
    await _rename(client, h, env_id, "/", "Y", "/", "X")
    await _rename(client, h, env_id, "/", "T", "/", "Y")
    assert sorted(await _plan(client, h, env_id, sid)) == [
        ("X", "вернуть версию 1 под прежним именем Y"),
        ("Y", "вернуть версию 1 под прежним именем X"),
    ]
    assert await _restore(client, h, env_id, sid) == {"restored": 2, "removed": 0}
    assert await _values(client, h, env_id) == before
    # Обмен - одна новая версия на ключ, без промежуточных имен.
    assert [v["name"] for v in await _history(client, h, env_id, "X")] == ["X", "Y", "T", "X"]
    await _rows_are_sound(client)


@pytest.mark.parametrize("old", ["A_OLD", "DB_URL_OLD"])
async def test_restore_after_rotation_by_rename(client: httpx.AsyncClient, owner_headers, env_id, old):
    h = owner_headers
    await _put(client, h, env_id, "DB_URL", "a")
    await _put(client, h, env_id, "DB_URL_NEW", "b")
    sid = await _snap(client, h, env_id)
    before = await _values(client, h, env_id)
    await _rename(client, h, env_id, "/", "DB_URL", "/", old)
    await _rename(client, h, env_id, "/", "DB_URL_NEW", "/", "DB_URL")
    await _restore(client, h, env_id, sid)
    assert await _values(client, h, env_id) == before
    await _rows_are_sound(client)


async def test_restore_takes_the_name_back_from_a_newer_key(client: httpx.AsyncClient, owner_headers, env_id):
    h = owner_headers
    await _put(client, h, env_id, "X", "a")
    sid = await _snap(client, h, env_id)
    await _rename(client, h, env_id, "/", "X", "/", "Y")
    await _put(client, h, env_id, "X", "new")
    assert sorted(await _plan(client, h, env_id, sid)) == [
        ("X", "удалить"),
        ("Y", "вернуть версию 1 под прежним именем X"),
    ]
    assert await _restore(client, h, env_id, sid) == {"restored": 1, "removed": 1}
    assert await _values(client, h, env_id) == {"/:X": "a"}
    # История не слита: у X своя, у новичка своя, и видно, как он назывался.
    assert [v["name"] for v in await _history(client, h, env_id, "X")] == ["X", "Y", "X"]
    assert [(v["name"], v["deleted"]) for v in await _history(client, h, env_id, "Y")] == [
        ("Y", True),
        ("X", False),
    ]
    await _rows_are_sound(client)


async def test_restore_takes_the_name_back_from_a_deleted_key(client: httpx.AsyncClient, owner_headers, env_id):
    h = owner_headers
    await _put(client, h, env_id, "X", "a")
    sid = await _snap(client, h, env_id)
    await _rename(client, h, env_id, "/", "X", "/", "Y")
    await _put(client, h, env_id, "X", "tmp")
    await _delete(client, h, env_id, "X")
    assert await _plan(client, h, env_id, sid) == [("Y", "вернуть версию 1 под прежним именем X")]
    assert await _restore(client, h, env_id, sid) == {"restored": 1, "removed": 0}
    assert await _values(client, h, env_id) == {"/:X": "a"}
    last = (await _history(client, h, env_id, "Y"))[0]
    assert last["deleted"] and last["comment"] == "снимок «до»: имя возвращено прежнему ключу"
    await _rows_are_sound(client)


async def test_restore_withdraws_a_proposal_for_the_returned_name(
    client: httpx.AsyncClient, owner_headers, env_id
):
    """Новый ключ предложили под именем, которое снимок возвращает прежнему:
    правка устарела, и план говорит об этом заранее."""
    h = owner_headers
    await _put(client, h, env_id, "X", "a")
    sid = await _snap(client, h, env_id)
    await _rename(client, h, env_id, "/", "X", "/", "Y")
    await _threshold(client, h, 30)
    uid = await _user(client, h, "dev", "developer")
    await _policy(
        client, h, subject_type="user", subject_id=uid, environment_id=env_id,
        actions=["list", "read", "write"],
    )
    dev = await login(client, "dev", PASS)
    assert (await _put(client, dev, env_id, "X", "proposed"))["pending"] is True
    assert sorted(await _plan(client, h, env_id, sid)) == [
        ("X", "снять ожидающую правку: имя возвращается прежнему ключу"),
        ("Y", "вернуть версию 1 под прежним именем X"),
    ]
    await _restore(client, h, env_id, sid)
    assert await _values(client, h, env_id) == {"/:X": "a"}
    pending = await client.get(f"/api/environments/{env_id}/pending", headers=h)
    assert pending.json() == []
    async with _factory(client)() as s:
        stale = await s.scalar(select(SecretVersion).where(SecretVersion.author == "dev"))
        assert (stale.status, stale.review_note) == ("rejected", secrets_store.STALE_NOTE)


async def test_plan_does_not_name_a_closed_folder(client: httpx.AsyncClient, owner_headers, unsealed):
    h = owner_headers
    _pid, envs = await _project(client, h, envs=("prod",))
    prod = envs["prod"]
    await _put(client, h, prod, "PAY", "v", path="/private")
    sid = await _snap(client, h, prod)
    await _rename(client, h, prod, "/private", "PAY", "/", "PUB")
    uid = await _user(client, h, "dev", "developer")
    await _pol(client, h, uid, prod, "/", ["list", "read"])
    await _pol(client, h, uid, prod, "/private", ["list"], allow=False)
    dev = await login(client, "dev", PASS)
    assert await _plan(client, dev, prod, sid) == [("PUB", "вернуть версию 1 в закрытую папку")]
    assert await _plan(client, h, prod, sid) == [("PUB", "вернуть версию 1 под прежним именем /private/PAY")]


async def _two_claims(client, h, prod) -> int:
    """Снимок, где на одно место претендуют два ключа: наследие старых версий,
    у которых имя строки расходилось с именем версии."""
    await _put(client, h, prod, "PAY", "old-private", path="/private")
    await _put(client, h, prod, "TWIN", "old-twin", path="/private")
    sid = await _snap(client, h, prod)
    await _rename(client, h, prod, "/private", "TWIN", "/", "PUB")
    await _put(client, h, prod, "PAY", "new-private", path="/private")
    async with _factory(client)() as s:
        # Имя и папка входят в связанные данные, поэтому версия шифруется заново.
        twin = await secrets_store.get_secret(s, prod, "/", "PUB")
        old = await secrets_store.get_version(s, twin, 1)
        box = client._transport.app.state.sealbox  # noqa: SLF001
        _gen, key = await secrets_store.envkeys.active(s, box, prod)
        aad = secrets_store.crypto.value_aad(env_id=prod, secret_id=twin.id, name="PAY", version=1)
        nonce, data = secrets_store.crypto.encrypt(key, b"old-twin", aad)
        old.name_at, old.nonce, old.ciphertext = "PAY", secrets_store.b64(nonce), secrets_store.b64(data)
        await s.commit()
    return sid


async def test_restore_says_when_a_name_cannot_come_back(client: httpx.AsyncClient, owner_headers, unsealed):
    h = owner_headers
    _pid, envs = await _project(client, h, envs=("prod",))
    prod = envs["prod"]
    sid = await _two_claims(client, h, prod)
    assert ("PUB", "вернуть версию 1 под нынешним именем: прежнее занято") in await _plan(client, h, prod, sid)
    assert await _restore(client, h, prod, sid) == {"restored": 2, "removed": 0, "kept": ["/:PUB"]}
    assert await _values(client, h, prod) == {"/private:PAY": "old-private", "/:PUB": "old-twin"}
    log = (await client.get("/api/audit", headers=h, params={"action": "snapshot_restored"})).json()["entries"]
    assert log[0]["detail"] == "возвращено 2, удалено 0, без прежнего имени 1"


async def test_restore_still_refuses_to_cross_a_closed_folder(client: httpx.AsyncClient, owner_headers, unsealed):
    h = owner_headers
    _pid, envs = await _project(client, h, envs=("prod",))
    prod = envs["prod"]
    sid = await _two_claims(client, h, prod)
    uid = await _user(client, h, "writer", "developer")
    await _pol(client, h, uid, prod, "/", ["list", "read", "write"])
    await _pol(client, h, uid, prod, "/private", ["list", "read"], allow=False)
    writer = await login(client, "writer", PASS)
    before = await _values(client, h, prod)
    res = await client.post(f"/api/environments/{prod}/snapshots/{sid}/restore", headers=writer)
    assert res.status_code == 403, res.text
    assert await _values(client, h, prod) == before


@pytest.mark.parametrize("seed", range(6))
async def test_restore_after_any_edits_gives_the_same_set(client: httpx.AsyncClient, owner_headers, unsealed, seed):
    """Что бы ни делали с ключами после снимка, набор возвращается тот же."""
    h = owner_headers
    dice = random.Random(seed)
    pid, envs = await _project(client, h, envs=("base",))
    base = envs["base"]
    for name in "ABC":
        await _put(client, h, base, name, f"base-{name}")
    env = base
    if seed % 2:
        env = await _child(client, h, pid, "kid", base)

    async def shuffle(steps: int) -> None:
        for n in range(steps):
            name, path = dice.choice("ABCDE"), dice.choice(["/", "/p"])
            what = dice.choice(["put", "put", "rename", "rename", "rename", "delete", "inherit"])
            url = f"/api/environments/{env}"
            if what == "put":
                await _put(client, h, env, name, f"v{n}", path=path)
            elif what == "rename":
                await client.post(
                    f"{url}/secret/rename", headers=h,
                    json={"path": path, "name": name, "new_path": dice.choice(["/", "/p"]), "new_name": dice.choice("ABCDE")},
                )
            elif what == "delete":
                await client.delete(f"{url}/secret", headers=h, params={"name": name, "path": path})
            else:
                await client.post(f"{url}/secret/inherit", headers=h, json={"name": name, "path": path})

    await shuffle(15)
    first = await _snap(client, h, env, "первый")
    want_first = await _values(client, h, env)
    await shuffle(25)
    second = await _snap(client, h, env, "второй")
    want_second = await _values(client, h, env)
    await shuffle(25)
    await _restore(client, h, env, first)
    assert await _values(client, h, env) == want_first
    await _rows_are_sound(client)
    await _restore(client, h, env, second)
    assert await _values(client, h, env) == want_second
    await _rows_are_sound(client)


# --- 3. недельная сводка


async def test_digest_waits_for_a_working_channel(client: httpx.AsyncClient, owner_headers, env_id, monkeypatch):
    await _put(client, owner_headers, env_id, "A", "1")
    await _last_week_done(client)
    await _put(client, owner_headers, env_id, "A", "2")
    sent: list[bool] = []
    answers = iter([False, True])

    async def later(_factory, _text):
        sent.append(next(answers))
        return sent[-1]

    monkeypatch.setattr(alerts, "notify_later", later)
    assert await fleet_watch.sweep_digest(_factory(client)) is False
    assert await fleet_watch.sweep_digest(_factory(client)) is True
    assert await fleet_watch.sweep_digest(_factory(client)) is False
    assert sent == [False, True]


# --- 4. отклоненный новый ключ не держит имя


async def test_a_rejected_new_key_frees_its_name(client: httpx.AsyncClient, owner_headers, env_id):
    h = owner_headers
    await _put(client, h, env_id, "OLD", "v")
    await _threshold(client, h, 30)
    uid = await _user(client, h, "dev", "developer")
    await _policy(
        client, h, subject_type="user", subject_id=uid, environment_id=env_id,
        actions=["list", "read", "write"],
    )
    dev = await login(client, "dev", PASS)
    assert (await _put(client, dev, env_id, "FRESH", "x"))["pending"] is True
    rename = {"path": "/", "name": "OLD", "new_path": "/", "new_name": "FRESH"}
    url = f"/api/environments/{env_id}/secret"
    # Пока правка ждет решения, имя занято, и отказ говорит чем.
    res = await client.post(f"{url}/rename", headers=h, json=rename)
    assert res.status_code == 409 and "ждет подтверждения" in res.json()["detail"], res.text
    res = await client.post(f"{url}/reject", headers=h, json={"name": "FRESH", "version": 1, "note": "нет"})
    assert res.status_code == 204, res.text
    await _rename(client, h, env_id, "/", "OLD", "/", "FRESH")
    assert await _values(client, h, env_id) == {"/:FRESH": "v"}
    # Отказ остался в истории.
    async with _factory(client)() as s:
        refused = await s.scalar(select(SecretVersion).where(SecretVersion.author == "dev"))
        assert refused.status == "rejected"
    await _rows_are_sound(client)
    # И прежнее имя снова можно занять.
    await _put(client, h, env_id, "OLD", "again")
    assert await _value(client, h, env_id, "OLD") == "again"


# --- 5. повтор имени в файле


@pytest.mark.parametrize("overwrite", [False, True])
async def test_the_last_line_wins(client: httpx.AsyncClient, owner_headers, env_id, overwrite):
    res = await client.post(
        f"/api/environments/{env_id}/import",
        headers=owner_headers,
        json={"text": "A=1\nB=2\nA=3\n# /p\nA=4\n", "overwrite": overwrite},
    )
    assert res.json() == {"created": 3, "updated": 0, "skipped": []}
    assert await _values(client, owner_headers, env_id) == {"/:A": "3", "/:B": "2", "/p:A": "4"}


async def test_import_counts_and_clears_the_expiry(client: httpx.AsyncClient, owner_headers, env_id):
    h = owner_headers
    for name in ("LIVE", "GONE"):
        await _put(client, h, env_id, name, "old")
        res = await client.post(
            f"/api/environments/{env_id}/secret/meta", headers=h,
            json={"name": name, "note": "", "expires_at": "2030-01-01"},
        )
        assert res.status_code == 200, res.text
    await _delete(client, h, env_id, "GONE")
    url = f"/api/environments/{env_id}/import"
    res = await client.post(url, headers=h, json={"text": "LIVE=1\nGONE=2\nNEW=3\n"})
    assert res.json() == {"created": 2, "updated": 0, "skipped": ["LIVE"]}
    res = await client.post(url, headers=h, json={"text": "LIVE=1\nGONE=2\n", "overwrite": True})
    assert res.json() == {"created": 0, "updated": 2, "skipped": []}
    async with _factory(client)() as s:
        rows = {row.name: row for row in await s.scalars(select(Secret))}
    # Срок живого ключа остается, заново заведенного - снят.
    assert rows["LIVE"].expires_at is not None and rows["GONE"].expires_at is None
    assert rows["GONE"].current_version == 4


# --- 6. журнал


async def test_idle_reads_each_target_once(client: httpx.AsyncClient, owner_headers, env_id):
    h = owner_headers
    await _put(client, h, env_id, "A", "1")
    await _put(client, h, env_id, "B", "1")
    for _ in range(3):
        assert await _value(client, h, env_id, "A") == "1"
    seen: list[str] = []
    engine = client._transport.app.state.engine.sync_engine  # noqa: SLF001

    def note(_conn, _cursor, statement, *_rest):
        seen.append(statement)

    event.listen(engine, "before_cursor_execute", note)
    try:
        res = await client.get(f"/api/environments/{env_id}/idle", headers=h)
    finally:
        event.remove(engine, "before_cursor_execute", note)
    assert [row["name"] for row in res.json()["rows"]] == ["B"]
    assert [s for s in seen if re.search(r"SELECT DISTINCT audit_log\.target", s)]


async def test_pg_target_index_serves_prefix_search(client: httpx.AsyncClient, owner_headers, env_id):
    async with client._transport.app.state.engine.connect() as conn:  # noqa: SLF001
        if conn.dialect.name != "postgresql":
            pytest.skip("про план Postgres")
        await conn.execute(text("SET enable_seqscan = off"))
        plan = "\n".join(
            await conn.scalars(text("EXPLAIN SELECT * FROM audit_log WHERE target LIKE '1:%' OR target = '1'"))
        )
    # Не просто упомянут: условие по началу строки ушло в индекс.
    assert "ix_audit_log_target" in plan and "~>=~" in plan, plan


# --- 7. health при зависшей базе


async def test_health_does_not_wait_for_a_hung_database(client: httpx.AsyncClient, monkeypatch):
    closed = asyncio.Event()

    class Hung:
        async def __aenter__(self):
            return self

        async def execute(self, _query):
            await asyncio.sleep(60)

        async def __aexit__(self, *_exc):
            # Закрытие соединения с зависшей базой тоже ждет сеть.
            await asyncio.sleep(0.5)
            closed.set()

    monkeypatch.setattr(health, "DB_TIMEOUT", 0.1)
    monkeypatch.setattr(client._transport.app.state, "session_factory", Hung)  # noqa: SLF001
    began = time.monotonic()
    res = await client.get("/api/health")
    took = time.monotonic() - began
    assert (res.status_code, res.json()["db"]) == (503, "down")
    assert took < 0.4, took
    # Соединение не брошено: его закрывает сама проверка, уже после ответа.
    await asyncio.wait_for(closed.wait(), 5)
    await asyncio.sleep(0.05)
    assert not health._abandoned  # noqa: SLF001


# --- 2. таймаут прокси


def test_nginx_waits_longer_than_a_minute():
    conf = (Path(__file__).resolve().parents[2] / "frontend" / "nginx.conf").read_text(encoding="utf-8")
    api = conf[conf.index("location /api/") : conf.index("location /assets/")]
    found = re.search(r"proxy_read_timeout (\d+)s;", api)
    assert found and int(found.group(1)) >= 300
