"""Оператор Kubernetes получает все ключи своей папки (operator 0.1.3).

Панель оставляла одно значение на имя по всему окружению, а оператор считал
ответ полным: ключ /other/DB_URL убирал /app/DB_URL из Secret приложения.
"""

import json

from tests.pass11_helpers import _put
from tests.test_folder_rights import _pol
from tests.test_machines import _logged


async def _setup(client, oh):
    res = await client.post(
        "/api/projects", headers=oh, json={"slug": "app", "environments": ["test"]}
    )
    envs = await client.get(f"/api/projects/{res.json()['id']}/environments", headers=oh)
    env = envs.json()[0]["id"]
    for name, value, path in (
        ("DB_URL", "root-db", "/"),
        ("DB_URL", "app-db", "/app"),
        ("TOKEN", "app-token", "/app"),
        ("DB_URL", "nested-db", "/app/sub"),
        ("DB_URL", "sibling-db", "/apple"),
        ("DB_URL", "other-db", "/other"),
    ):
        assert (await _put(client, oh, env, name, value, path=path)).status_code == 200
    box = (await client.post("/api/machines", headers=oh, json={"name": "oper"})).json()
    return env, box


async def _token(client, box) -> dict:
    res = await client.post(
        "/api/v1/machine/token",
        json={"client_id": box["client_id"], "client_secret": box["client_secret"]},
    )
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


async def _read(client, headers, **extra):
    return await client.get(
        "/api/v1/machine/secrets", headers=headers, params={"project": "app", "env": "test", **extra}
    )


def _pairs(res) -> list[tuple[str, str, str]]:
    assert res.status_code == 200, res.text
    return [(v["path"], v["name"], v["value"]) for v in res.json()["values"]]


async def test_folder_returns_same_names_and_marks_the_answer(client, owner_headers, unsealed):
    env, box = await _setup(client, owner_headers)
    await _pol(client, owner_headers, box["id"], env, "/", ["list", "read"], subject="machine")
    headers = await _token(client, box)

    res = await _read(client, headers, folder="/app")
    assert res.json()["folder"] == "/app"
    # Порядок путей - часть договора: оператор выбирает последнее значение.
    assert _pairs(res) == [
        ("/app", "DB_URL", "app-db"),
        ("/app", "TOKEN", "app-token"),
        ("/app/sub", "DB_URL", "nested-db"),
    ]
    res = await _read(client, headers, folder="/")
    assert res.json()["folder"] == "/"
    assert len(_pairs(res)) == 6
    assert _pairs(await _read(client, headers, folder="/none")) == []
    assert (await _read(client, headers, folder="")).status_code == 422


async def test_answer_without_folder_is_unchanged(client, owner_headers, unsealed):
    env, box = await _setup(client, owner_headers)
    await _pol(client, owner_headers, box["id"], env, "/", ["list", "read"], subject="machine")
    res = await _read(client, await _token(client, box))
    # Байт в байт ответ 1.2.4: старый оператор отвергает незнакомые поля.
    expected = {
        "project": "app",
        "environment": "test",
        "values": [
            {"name": "TOKEN", "path": "/app", "value": "app-token"},
            {"name": "DB_URL", "path": "/other", "value": "other-db"},
        ],
        "e2e": False,
        "project_key": None,
    }
    assert res.content == json.dumps(expected, separators=(",", ":")).encode()


async def test_folder_does_not_widen_machine_rights(client, owner_headers, unsealed):
    env, box = await _setup(client, owner_headers)
    await _pol(client, owner_headers, box["id"], env, "/app", ["list", "read"], subject="machine")
    headers = await _token(client, box)
    assert {path for path, _, _ in _pairs(await _read(client, headers, folder="/"))} == {
        "/app",
        "/app/sub",
    }
    assert _pairs(await _read(client, headers, folder="/other")) == []


async def test_reading_folders_in_turn_does_not_flood_the_log(client, owner_headers, unsealed):
    env, box = await _setup(client, owner_headers)
    await _pol(client, owner_headers, box["id"], env, "/", ["list", "read"], subject="machine")
    headers = await _token(client, box)
    for _ in range(3):
        for folder in ("/app", "/other"):
            assert (await _read(client, headers, folder=folder)).status_code == 200
    assert len(await _logged(client, owner_headers, "machine_read")) == 1
