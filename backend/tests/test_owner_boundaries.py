"""Что админ не делает, хотя по данным равен владельцу (1.1.4).

Корневой ключ сейфа, каналы оповещений и копия журнала защищают панель от тех,
кто ею управляет. В 1.1.2 их получил и админ: ротация ключа оставляла новый
ключ у него и после понижения, а пустой приемник журнала скрывал его же
действия. Здесь же запреты иерархии учеток, которые раньше проверялись только
на отключении.
"""

import secrets

import httpx
from sqlalchemy import select

from app import alerts, totp
from app.models import AuditLog
from tests.conftest import login

ADMIN_PASSWORD = "admin-fixture-2026"


async def _admin(client, owner_headers, username="panel-admin") -> tuple[int, dict[str, str]]:
    created = await client.post(
        "/api/users",
        headers=owner_headers,
        json={"username": username, "password": ADMIN_PASSWORD, "role": "admin"},
    )
    assert created.status_code == 201, created.text
    return created.json()["id"], await login(client, username, ADMIN_PASSWORD)


async def _actions(client) -> set[str]:
    async with client._transport.app.state.session_factory() as session:
        return set((await session.scalars(select(AuditLog.action))).all())


async def _alert_config(client) -> dict:
    async with client._transport.app.state.session_factory() as session:
        return await alerts.get_config(session)


async def test_admin_cannot_create_the_vault(client: httpx.AsyncClient, owner_headers):
    _, admin = await _admin(client, owner_headers)
    prepared = await client.post("/api/vault/init/prepare", headers=admin, json={"mode": "single"})
    assert prepared.status_code == 403
    assert (await client.post("/api/vault/init", headers=admin, json={"mode": "env"})).status_code == 403
    status = (await client.get("/api/vault/status", headers=owner_headers)).json()
    assert status["initialized"] is False


async def test_admin_cannot_rotate_or_keep_the_root_key(
    client: httpx.AsyncClient, owner_headers, unsealed
):
    _, admin = await _admin(client, owner_headers)
    before = (await client.get("/api/vault/status", headers=owner_headers)).json()

    for path in (
        "/api/vault/rotate-root/prepare",
        "/api/vault/rotate-root",
        "/api/vault/remember-key",
        "/api/vault/forget-key",
    ):
        res = await client.post(path, headers=admin, json={})
        assert res.status_code == 403, (path, res.text)
        assert res.json()["detail"] == "Требуются права владельца панели"

    after = (await client.get("/api/vault/status", headers=owner_headers)).json()
    assert after["root_generation"] == before["root_generation"]
    assert after["sealed"] is False
    assert not {"vault_root_rotated", "vault_key_remembered", "vault_key_forgotten"} & await _actions(client)

    # Запереть может и админ: это защита, отпереть без ключа он все равно не сможет.
    assert (await client.post("/api/vault/seal", headers=admin)).status_code == 200


async def test_admin_sees_but_does_not_change_alerts(
    client: httpx.AsyncClient, owner_headers
):
    saved = await client.put(
        "/api/ops/alerts",
        headers=owner_headers,
        json={"telegram_token": "123456:synthetic-token", "telegram_chat": "-1001234567890"},
    )
    assert saved.status_code == 200, saved.text
    _, admin = await _admin(client, owner_headers)

    assert (await client.get("/api/ops/alerts", headers=admin)).status_code == 200
    for body in (
        {"telegram_chat": "-"},
        {"telegram_token": "-"},
        {"audit_webhook": "https://audit.example.invalid/hook"},
        {"webhook": "https://hooks.example.invalid/x"},
    ):
        res = await client.put("/api/ops/alerts", headers=admin, json=body)
        assert res.status_code == 403, (body, res.text)

    config = await _alert_config(client)
    assert config["telegram_chat"] == "-1001234567890"
    assert config["telegram_token"] == "123456:synthetic-token"
    assert config["audit_webhook"] == "" and config["webhook"] == ""


async def test_admin_needs_second_factor_for_emergency_archive(
    client: httpx.AsyncClient, owner_headers, env_id
):
    _, admin = await _admin(client, owner_headers)
    body = {"password": "archive-fixture-password", "login_password": ADMIN_PASSWORD}

    refused = await client.post("/api/ops/emergency", headers=admin, json=body)
    assert refused.status_code == 403
    assert refused.json()["detail"] == "Админу для аварийного архива нужен второй фактор"
    assert "emergency_archive" not in await _actions(client)

    secret = (await client.post("/api/auth/2fa/start", headers=admin)).json()["secret"]
    counter = totp.counter_now()
    enabled = await client.post(
        "/api/auth/2fa/enable",
        headers=admin,
        json={"code": totp._code(secret, counter), "password": ADMIN_PASSWORD},
    )
    assert enabled.status_code == 200, enabled.text
    admin = {"Authorization": f"Bearer {enabled.json()['access_token']}"}

    no_code = await client.post("/api/ops/emergency", headers=admin, json=body)
    assert no_code.status_code == 403
    assert no_code.json()["detail"] == "Нужен код второго фактора"

    archive = await client.post(
        "/api/ops/emergency", headers=admin, json={**body, "otp": totp._code(secret, counter + 1)}
    )
    assert archive.status_code == 200, archive.text
    assert "Content-Disposition" in archive.headers


async def test_admin_cannot_touch_owner_or_another_admin(client: httpx.AsyncClient, owner_headers):
    _, admin = await _admin(client, owner_headers)
    other_id, _ = await _admin(client, owner_headers, "other-admin")
    owner_id = next(
        u["id"] for u in (await client.get("/api/users", headers=owner_headers)).json() if u["role"] == "owner"
    )
    junior = await client.post(
        "/api/users",
        headers=admin,
        json={"username": "junior", "password": "member-pass-2026", "role": "developer"},
    )
    assert junior.status_code == 201, junior.text
    junior_id = junior.json()["id"]

    for target in (owner_id, other_id):
        new_password = secrets.token_urlsafe(24)
        reset = await client.post(
            f"/api/users/{target}/password", headers=admin, json={"new_password": new_password}
        )
        assert reset.status_code == 403, reset.text
        assert (await client.post(f"/api/users/{target}/2fa/reset", headers=admin)).status_code == 403
        for change in ({"role": "maintainer"}, {"role": "viewer"}):
            res = await client.patch(f"/api/users/{target}", headers=admin, json=change)
            assert res.status_code == 403, (target, change, res.text)

    for role in ("owner", "admin"):
        raised = await client.patch(
            f"/api/users/{junior_id}",
            headers=admin,
            json={"role": role, "new_password": secrets.token_urlsafe(24)},
        )
        assert raised.status_code == 403, (role, raised.text)

    roles = {u["id"]: u["role"] for u in (await client.get("/api/users", headers=owner_headers)).json()}
    assert (roles[owner_id], roles[other_id], roles[junior_id]) == ("owner", "admin", "developer")
    # Владелец по-прежнему входит своим паролем: сброс админа не прошел.
    assert (await client.get("/api/auth/me", headers=owner_headers)).status_code == 200
