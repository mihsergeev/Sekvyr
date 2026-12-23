"""Аудит 1.2.5: права, гонки и разбор ввода."""

import asyncio
import json

import pytest

from app import importers, secrets_store, urlguard
from tests.conftest import login
from tests.test_folder_rights import PASS, _pol, _put, _setup, _user


async def _names(client, headers, env):
    rows = (await client.get(f"/api/environments/{env}/secrets", headers=headers)).json()
    return {row["name"]: row["inherited_from"] for row in rows}


async def _child_of(client, headers, child, parent):
    res = await client.patch(
        f"/api/environments/{child}", headers=headers, json={"parent_id": parent}
    )
    assert res.status_code == 200, res.text


async def test_reparent_needs_delete_only_when_a_key_disappears(client, owner_headers, unsealed):
    _pid, envs = await _setup(client, owner_headers)
    dev, prod = envs["dev"], envs["prod"]
    await _child_of(client, owner_headers, prod, dev)
    await _put(client, owner_headers, dev, "INHERITED", "parent-value")
    uid = await _user(client, owner_headers, "lead", "maintainer")
    await _pol(client, owner_headers, uid, prod, "/", ["list", "read", "write"])
    lead = await login(client, "lead", PASS)

    lost = await client.patch(
        f"/api/environments/{prod}", headers=lead, json={"parent_id": None}
    )
    assert lost.status_code == 403, lost.text
    assert "INHERITED" in await _names(client, owner_headers, prod)

    # Свой ключ перекрывает родительский: при смене родителя ничего не исчезает.
    await _put(client, owner_headers, prod, "INHERITED", "own-value")
    kept = await client.patch(
        f"/api/environments/{prod}", headers=lead, json={"parent_id": None}
    )
    assert kept.status_code == 200, kept.text


async def test_reparent_with_delete_may_drop_keys(client, owner_headers, unsealed):
    _pid, envs = await _setup(client, owner_headers)
    dev, prod = envs["dev"], envs["prod"]
    await _child_of(client, owner_headers, prod, dev)
    await _put(client, owner_headers, dev, "INHERITED", "parent-value")
    uid = await _user(client, owner_headers, "lead", "maintainer")
    await _pol(client, owner_headers, uid, prod, "/", ["list", "read", "write", "delete"])
    lead = await login(client, "lead", PASS)
    res = await client.patch(f"/api/environments/{prod}", headers=lead, json={"parent_id": None})
    assert res.status_code == 200, res.text
    assert "INHERITED" not in await _names(client, owner_headers, prod)


@pytest.mark.parametrize("change", [{"disabled": True}, {"role": "viewer"}])
async def test_late_pending_of_a_changed_author_is_not_approved(
    client, owner_headers, env_id, monkeypatch, change
):
    pid = (await client.get("/api/projects", headers=owner_headers)).json()[0]["id"]
    res = await client.patch(
        f"/api/projects/{pid}", headers=owner_headers, json={"approval_min_level": 40}
    )
    assert res.status_code == 200, res.text
    uid = await _user(client, owner_headers, "dv", "developer")
    await _pol(client, owner_headers, uid, env_id, "/", ["list", "read", "write"])
    dv = await login(client, "dv", PASS)
    entered, go = asyncio.Event(), asyncio.Event()
    real = secrets_store.set_value

    async def gated(*args, **kwargs):
        entered.set()
        await go.wait()
        return await real(*args, **kwargs)

    monkeypatch.setattr(secrets_store, "set_value", gated)
    task = asyncio.create_task(
        client.put(
            f"/api/environments/{env_id}/secrets",
            headers=dv,
            json={"name": "LATE", "value": "v", "path": "/"},
        )
    )
    await asyncio.wait_for(entered.wait(), 10)
    changed = await client.patch(f"/api/users/{uid}", headers=owner_headers, json=change)
    assert changed.status_code == 200, changed.text
    go.set()
    await task

    review = {"name": "LATE", "path": "/", "version": 1}
    base = f"/api/environments/{env_id}/secret"
    approved = await client.post(f"{base}/approve", headers=owner_headers, json=review)
    assert approved.status_code in (404, 409), approved.text
    if approved.status_code == 409:
        rejected = await client.post(f"{base}/reject", headers=owner_headers, json=review)
        assert rejected.status_code == 204, rejected.text
    assert "LATE" not in await _names(client, owner_headers, env_id)


@pytest.mark.parametrize(
    "host", ["a..example.invalid", ".example.invalid", "a" * 64 + ".example.invalid", "[abc]"]
)
async def test_malformed_host_is_a_400(client, owner_headers, env_id, host):
    for check in (urlguard.check_outbound_url, urlguard.check_source_url):
        with pytest.raises(urlguard.UrlNotAllowed):
            await check(f"https://{host}/")
    alerts = await client.put(
        "/api/ops/alerts", headers=owner_headers, json={"webhook": f"https://{host}/h"}
    )
    assert alerts.status_code == 400, alerts.text
    source = {"url": f"https://{host}", "client_id": "x", "client_secret": "y"}
    res = await client.post(
        "/api/migrate/infisical/projects",
        headers=owner_headers,
        json={**source, "environment_id": env_id},
    )
    assert res.status_code == 400, res.text


async def test_lone_surrogate_is_a_400(client, owner_headers, env_id):
    pid = (await client.get("/api/projects", headers=owner_headers)).json()[0]["id"]
    made = await client.post("/api/machines", headers=owner_headers, json={"name": "srv"})
    headers = {**owner_headers, "Content-Type": "application/json"}
    for url, field in (
        (f"/api/projects/{pid}", "title"),
        (f"/api/environments/{env_id}", "title"),
        (f"/api/machines/{made.json()['id']}", "description"),
    ):
        res = await client.patch(url, headers=headers, content='{"%s": "\\ud800"}' % field)
        assert res.status_code in (400, 422), (url, res.text)


async def test_migration_skips_a_value_that_is_not_unicode(
    client, owner_headers, env_id, monkeypatch
):
    async def fetch(*_args, **_kwargs):
        return importers.Fetched(
            items=[
                importers.Item(path="/", name="BAD", value=json.loads('"\\ud800"')),
                importers.Item(path="/", name="GOOD", value="fine"),
            ]
        )

    monkeypatch.setattr(importers, "vault_fetch", fetch)
    body = {
        "source": "vault",
        "url": "http://198.51.100.7:8200",
        "token": "t",
        "environment_id": env_id,
    }
    preview = await client.post("/api/migrate/preview", headers=owner_headers, json=body)
    assert preview.status_code == 200, preview.text
    assert (preview.json()["skip"], preview.json()["create"]) == (1, 1)
    applied = await client.post("/api/migrate/apply", headers=owner_headers, json=body)
    assert applied.status_code == 200, applied.text
    assert applied.json()["skipped"] == ["BAD (недопустимые символы)"]
    assert set(await _names(client, owner_headers, env_id)) >= {"GOOD"}


async def test_machine_and_cluster_names_are_not_blank(client, owner_headers):
    assert (
        await client.post("/api/machines", headers=owner_headers, json={"name": "  "})
    ).status_code == 400
    made = await client.post("/api/machines", headers=owner_headers, json={"name": "srv"})
    url = f"/api/machines/{made.json()['id']}"
    assert (await client.patch(url, headers=owner_headers, json={"name": "  "})).status_code == 400
    assert (await client.delete(url, headers=owner_headers)).status_code == 400


async def test_hidden_parent_is_not_named(client, owner_headers, unsealed):
    _pid, envs = await _setup(client, owner_headers)
    dev, prod = envs["dev"], envs["prod"]
    await _child_of(client, owner_headers, prod, dev)
    await _put(client, owner_headers, dev, "INHERITED", "parent-value")
    uid = await _user(client, owner_headers, "rd", "developer")
    await _pol(client, owner_headers, uid, prod, "/", ["list", "read"])
    reader = await login(client, "rd", PASS)
    assert (await _names(client, reader, prod))["INHERITED"] == "родитель"
    values = (await client.get(f"/api/environments/{prod}/values", headers=reader)).json()
    assert {row["inherited_from"] for row in values if row["name"] == "INHERITED"} == {"родитель"}
    assert (await _names(client, owner_headers, prod))["INHERITED"] == "dev"


async def test_second_factor_condition_is_refused_for_a_machine(client, owner_headers, env_id):
    made = await client.post("/api/machines", headers=owner_headers, json={"name": "srv"})
    policy = {
        "subject_type": "machine",
        "subject_id": made.json()["id"],
        "environment_id": env_id,
        "path_prefix": "/",
        "actions": ["list", "read"],
        "effect": "allow",
    }
    refused = await client.post(
        "/api/policies", headers=owner_headers, json={**policy, "require_2fa": True}
    )
    assert refused.status_code == 400, refused.text
    allowed = await client.post("/api/policies", headers=owner_headers, json=policy)
    assert allowed.status_code == 201, allowed.text
