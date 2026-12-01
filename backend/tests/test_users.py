"""Иерархия ролей: кто кем может распоряжаться."""

import asyncio
import secrets

import httpx
import pytest

from app import deps
from app.api import users
from tests.conftest import login


async def _create(client, headers, username, role, password="member-pass-2026"):
    return await client.post(
        "/api/users",
        headers=headers,
        json={"username": username, "password": password, "role": role},
    )


async def test_owner_creates_and_lists(client: httpx.AsyncClient, owner_headers):
    res = await _create(client, owner_headers, "dev", "developer")
    assert res.status_code == 201, res.text
    assert res.json()["role"] == "developer"

    listed = await client.get("/api/users", headers=owner_headers)
    assert listed.status_code == 200
    assert {u["username"] for u in listed.json()} == {"owner", "dev"}


async def test_cannot_grant_role_at_or_above_own(client: httpx.AsyncClient, owner_headers):
    await _create(client, owner_headers, "boss", "maintainer")
    boss = await login(client, "boss", "member-pass-2026")

    # ответственный не заводит ответственного и уж тем более владельца
    assert (await _create(client, boss, "peer", "maintainer")).status_code == 403
    assert (await _create(client, boss, "root2", "owner")).status_code == 403
    # ...но роль ниже своей - пожалуйста
    assert (await _create(client, boss, "dev", "developer")).status_code == 201


async def test_cannot_touch_equal_or_higher(client: httpx.AsyncClient, owner_headers):
    await _create(client, owner_headers, "boss", "maintainer")
    await _create(client, owner_headers, "boss2", "maintainer")
    boss = await login(client, "boss", "member-pass-2026")

    users = {u["username"]: u["id"] for u in (await client.get("/api/users", headers=owner_headers)).json()}
    # равного трогать нельзя
    assert (
        await client.patch(f"/api/users/{users['boss2']}", headers=boss, json={"disabled": True})
    ).status_code == 403
    # владельца тем более
    assert (
        await client.patch(f"/api/users/{users['owner']}", headers=boss, json={"disabled": True})
    ).status_code == 403


@pytest.mark.parametrize("change, expected", [("promote_target", 403), ("disable_actor", 401)])
async def test_password_reset_revalidates_roles_after_hashing(client, owner_headers, monkeypatch, change, expected):
    actor = await _create(client, owner_headers, "boss", "maintainer")
    assert actor.status_code == 201
    created = await _create(client, owner_headers, "dev", "developer")
    assert created.status_code == 201
    user_id = created.json()["id"]
    boss = await login(client, "boss", "member-pass-2026")
    hashing, release = asyncio.Event(), asyncio.Event()
    hash_password = users.hash_password_async

    async def pause_hashing(password):
        hashing.set()
        await release.wait()
        return await hash_password(password)

    monkeypatch.setattr(users, "hash_password_async", pause_hashing)
    reset = asyncio.create_task(client.post(
        f"/api/users/{user_id}/password", headers=boss, json={"new_password": "new-member-password"},
    ))
    try:
        await asyncio.wait_for(hashing.wait(), timeout=5)
        if change == "promote_target":
            changed = await client.patch(f"/api/users/{user_id}", headers=owner_headers, json={"role": "maintainer"})
        else:
            changed = await client.patch(f"/api/users/{actor.json()['id']}", headers=owner_headers, json={"disabled": True})
        assert changed.status_code == 200
    finally:
        release.set()
        result = await reset

    assert result.status_code == expected
    assert await login(client, "dev", "member-pass-2026")


async def test_viewer_cannot_change_anything(client: httpx.AsyncClient, owner_headers):
    await _create(client, owner_headers, "watcher", "viewer")
    watcher = await login(client, "watcher", "member-pass-2026")
    res = await _create(client, watcher, "someone", "viewer")
    assert res.status_code == 403


async def test_last_owner_is_protected(client: httpx.AsyncClient, owner_headers):
    """Единственного владельца нельзя ни отключить, ни разжаловать - иначе
    панель останется без того, кто может выдать права."""
    users = {u["username"]: u["id"] for u in (await client.get("/api/users", headers=owner_headers)).json()}
    owner_id = users["owner"]
    assert (
        await client.patch(f"/api/users/{owner_id}", headers=owner_headers, json={"disabled": True})
    ).status_code == 403  # себя трогать нельзя вовсе: роль не строго ниже


async def test_disabled_user_cannot_log_in(client: httpx.AsyncClient, owner_headers):
    await _create(client, owner_headers, "dev", "developer")
    dev_headers = await login(client, "dev", "member-pass-2026")
    users = {u["username"]: u["id"] for u in (await client.get("/api/users", headers=owner_headers)).json()}

    res = await client.patch(
        f"/api/users/{users['dev']}", headers=owner_headers, json={"disabled": True}
    )
    assert res.status_code == 200

    # выданный ранее токен перестает работать сразу, а не по истечении срока
    assert (await client.get("/api/auth/me", headers=dev_headers)).status_code == 401
    fresh = await client.post(
        "/api/auth/login", json={"username": "dev", "password": "member-pass-2026"}
    )
    assert fresh.status_code == 401


async def test_password_reset_by_superior(client: httpx.AsyncClient, owner_headers):
    await _create(client, owner_headers, "dev", "developer")
    dev_headers = await login(client, "dev", "member-pass-2026")
    users = {u["username"]: u["id"] for u in (await client.get("/api/users", headers=owner_headers)).json()}

    res = await client.post(
        f"/api/users/{users['dev']}/password",
        headers=owner_headers,
        json={"new_password": "reset-pass-2026"},
    )
    assert res.status_code == 204
    assert (await client.get("/api/auth/me", headers=dev_headers)).status_code == 401
    assert await login(client, "dev", "reset-pass-2026")


async def test_developer_does_not_see_user_list(client: httpx.AsyncClient, owner_headers):
    await _create(client, owner_headers, "dev", "developer")
    dev_headers = await login(client, "dev", "member-pass-2026")
    assert (await client.get("/api/users", headers=dev_headers)).status_code == 403

async def test_user_allow_ips_cuts_off_other_addresses(
    client: httpx.AsyncClient, owner_headers
):
    """Учетной записи можно задать, откуда пускать: украденный пароль перестает
    работать откуда угодно.

    Проверка идет на каждом запросе, а не только при входе, - иначе токен,
    уехавший вместе с сессией, доживал бы свой срок с чужого адреса.
    """
    made = await client.post(
        "/api/users",
        headers=owner_headers,
        json={"username": "remote", "password": "длинный-пароль-1234", "role": "developer"},
    )
    assert made.status_code == 201, made.text
    user_id = made.json()["id"]

    token = (
        await client.post(
            "/api/auth/login",
            json={"username": "remote", "password": "длинный-пароль-1234"},
        )
    ).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    assert (await client.get("/api/projects", headers=headers)).status_code == 200

    # Разрешаем только чужую сеть - своих запросов это уже не пускает.
    patched = await client.patch(
        f"/api/users/{user_id}", headers=owner_headers, json={"allow_ips": "10.20.30.0/24"}
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["allow_ips"] == "10.20.30.0/24"

    closed = await client.get("/api/projects", headers=headers)
    assert closed.status_code == 403

    # Пустой список возвращает прежнее поведение.
    await client.patch(f"/api/users/{user_id}", headers=owner_headers, json={"allow_ips": ""})
    assert (await client.get("/api/projects", headers=headers)).status_code == 200


async def test_user_allow_ips_rejects_nonsense(client: httpx.AsyncClient, owner_headers):
    """Опечатка в подсети должна всплыть здесь, а не тем, что человек однажды
    не сможет войти."""
    made = await client.post(
        "/api/users",
        headers=owner_headers,
        json={"username": "typo", "password": "длинный-пароль-1234", "role": "viewer"},
    )
    res = await client.patch(
        f"/api/users/{made.json()['id']}",
        headers=owner_headers,
        json={"allow_ips": "10.0.0.0/8 не-адрес"},
    )
    assert res.status_code == 400


async def test_password_reset_needs_the_same_rights(
    client: httpx.AsyncClient, owner_headers, env_id
):
    """Задать чужой пароль - значит войти под этим именем со всеми его правами:
    ответственный без доступа к проду не входит туда через разработчика."""
    dev = await _create(client, owner_headers, "dev", "developer")
    await client.post(
        "/api/policies",
        headers=owner_headers,
        json={
            "subject_type": "user",
            "subject_id": dev.json()["id"],
            "environment_id": env_id,
            "path_prefix": "/",
            "actions": ["list", "read"],
            "effect": "allow",
        },
    )
    keeper = await _create(client, owner_headers, "keeper", "maintainer", "keeper-pass-2026")
    keeper_headers = await login(client, "keeper", "keeper-pass-2026")
    res = await client.post(
        f"/api/users/{dev.json()['id']}/password",
        headers=keeper_headers,
        json={"new_password": "taken-over-2026"},
    )
    assert res.status_code == 403, res.text
    assert (
        await client.post(
            "/api/auth/login", json={"username": "dev", "password": "taken-over-2026"}
        )
    ).status_code == 401

    # С теми же правами - можно: это обычный случай "человек забыл пароль".
    await client.post(
        "/api/policies",
        headers=owner_headers,
        json={
            "subject_type": "user",
            "subject_id": keeper.json()["id"],
            "environment_id": env_id,
            "path_prefix": "/",
            "actions": ["list", "read"],
            "effect": "allow",
        },
    )
    res = await client.post(
        f"/api/users/{dev.json()['id']}/password",
        headers=keeper_headers,
        json={"new_password": "forgot-it-2026"},
    )
    assert res.status_code == 204, res.text


async def test_admin_has_full_panel_access_without_policy(client, owner_headers, env_id):
    created = await _create(client, owner_headers, "panel-admin", "admin")
    assert created.status_code == 201
    assert created.json()["role_title"] == "Админ"
    admin = await login(client, "panel-admin", "member-pass-2026")

    me = (await client.get("/api/auth/me", headers=admin)).json()
    assert (me["role"], me["level"]) == ("admin", 40)
    projects = await client.get("/api/projects", headers=admin)
    project_id = projects.json()[0]["id"]
    threshold = await client.patch(
        f"/api/projects/{project_id}", headers=admin, json={"approval_min_level": 40}
    )
    assert threshold.status_code == 200
    assert (await client.get("/api/policies", headers=admin)).status_code == 200
    assert (await client.get("/api/ops/alerts", headers=admin)).status_code == 200

    change = await client.put(
        f"/api/environments/{env_id}/secrets",
        headers=admin,
        json={"name": "FIXTURE_VALUE", "path": "/example", "value": "synthetic-value"},
    )
    assert change.status_code == 200
    assert change.json()["pending"] is False
    read = await client.get(
        f"/api/environments/{env_id}/secret", headers=admin,
        params={"name": "FIXTURE_VALUE", "path": "/example"},
    )
    assert read.status_code == 200
    assert read.json()["value"] == "synthetic-value"
    found = await client.get("/api/search", headers=admin, params={"q": "FIXTURE_VALUE"})
    assert found.status_code == 200
    assert "FIXTURE_VALUE" in found.text

    # Архив админ собирает только со своим вторым фактором: test_owner_boundaries.py.
    archive = await client.post(
        "/api/ops/emergency", headers=admin,
        json={"password": "archive-fixture-password", "login_password": "member-pass-2026"},
    )
    assert archive.status_code == 403


async def test_admin_account_hierarchy_and_revocation(client, owner_headers, env_id):
    placed = await _create(client, owner_headers, "candidate", "maintainer")
    assert placed.status_code == 201
    user_id = placed.json()["id"]
    before = await login(client, "candidate", "member-pass-2026")
    assert (await _create(client, before, "higher", "admin")).status_code == 403

    for incomplete in ({"role": "admin"}, {"role": "admin", "new_password": "member-pass-2026"}):
        result = await client.patch(f"/api/users/{user_id}", headers=owner_headers, json=incomplete)
        assert result.status_code == 400
        assert (await client.get("/api/auth/me", headers=before)).json()["role"] == "maintainer"

    new_password = secrets.token_urlsafe(24)
    promoted = await client.patch(
        f"/api/users/{user_id}", headers=owner_headers, json={"role": "admin", "new_password": new_password}
    )
    assert promoted.status_code == 200
    assert "new_password" not in promoted.json()
    assert (await client.get("/api/auth/me", headers=before)).status_code == 401
    former = await client.post("/api/auth/login", json={"username": "candidate", "password": "member-pass-2026"})
    assert former.status_code == 401
    admin = await login(client, "candidate", new_password)
    other = await _create(client, owner_headers, "other-admin", "admin")
    assert other.status_code == 201
    for blocked in ("admin", "owner"):
        assert (await _create(client, admin, "high-account", blocked)).status_code == 403

    listed = await client.get("/api/users", headers=admin)
    protected_ids = [u["id"] for u in listed.json() if u["role"] in {"owner", "admin"}]
    for target in protected_ids:
        denied = await client.patch(f"/api/users/{target}", headers=admin, json={"disabled": True})
        assert denied.status_code == 403

    member = await _create(client, admin, "junior", "viewer")
    assert member.status_code == 201
    member_id = member.json()["id"]
    for headers, disabled, expected in [
        (admin, True, 200), (admin, False, 200), (owner_headers, True, 200), (admin, False, 403),
    ]:
        change = await client.patch(f"/api/users/{member_id}", headers=headers, json={"disabled": disabled})
        assert change.status_code == expected

    accounts = (await client.get("/api/users", headers=admin)).json()
    assert next(account for account in accounts if account["id"] == member_id)["can_enable"] is False

    demoted = await client.patch(f"/api/users/{user_id}", headers=owner_headers, json={"role": "maintainer"})
    assert demoted.status_code == 200
    assert (await client.get("/api/projects", headers=admin)).status_code == 401
    after = await login(client, "candidate", new_password)
    assert (await client.get("/api/projects", headers=after)).json() == []
    assert (await client.get("/api/policies", headers=after)).status_code == 403


async def test_admin_writes_lock_the_actor(client, owner_headers, unsealed, monkeypatch):
    created = await _create(client, owner_headers, "panel-maintenance", "admin")
    assert created.status_code == 201
    headers = await login(client, "panel-maintenance", "member-pass-2026")
    user_id = created.json()["id"]
    locked = []
    original = deps.lock_user

    async def record_lock(session, target_id):
        current = await original(session, target_id)
        locked.append((current.id, current.role, session.in_transaction()))
        return current

    monkeypatch.setattr(deps, "lock_user", record_lock)
    assert (await client.get("/api/projects", headers=headers)).status_code == 200
    assert locked == []
    created = await client.post("/api/projects", headers=headers, json={"slug": "example", "title": "Example"})
    assert created.status_code == 201
    assert locked == [(user_id, "admin", True)]
