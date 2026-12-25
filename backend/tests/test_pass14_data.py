"""Third review: a set of values comes from one moment, and other data findings."""
from datetime import datetime, timedelta, timezone

import pytest

from app import lint_watch, secrets_store
from tests.pass11_helpers import _put, _values
from tests.test_pass9_backend import Gate, _bearer, _gated, _machine, gate_async


async def _child(client, h, env_id):
    project = next(p for p in (await client.get("/api/projects", headers=h)).json() if p["slug"] == "billing")
    answer = await client.post(f"/api/projects/{project['id']}/environments", headers=h, json={"name": "child", "parent_id": env_id})
    assert answer.status_code == 201, answer.text
    return answer.json()["id"]


@pytest.mark.parametrize("change", ["override", "inherit"])
@pytest.mark.parametrize("place", ["values_of", "env_chain"])
async def test_machine_never_loses_a_key_that_moves_between_levels(client, owner_headers, env_id, monkeypatch, change, place):
    h = owner_headers
    child = await _child(client, h, env_id)
    assert (await _put(client, h, env_id, "DB_URL", "parent")).status_code == 200
    if change == "inherit":
        assert (await _put(client, h, child, "DB_URL", "own")).status_code == 200
    head = await _bearer(client, await _machine(client, h, child))
    gate = Gate("reader")
    gate_async(monkeypatch, secrets_store, place, gate)
    task = await _gated("reader", client.get("/api/v1/machine/secrets", headers=head, params={"project": "billing", "env": "child"}), gate)
    if change == "override":
        assert (await _put(client, h, child, "DB_URL", "own")).status_code == 200
    else:
        answer = await client.post(f"/api/environments/{child}/secret/inherit", headers=h, json={"name": "DB_URL", "path": "/"})
        assert answer.status_code == 200, answer.text
    gate.release.set()
    answer = await task
    assert answer.status_code == 200, answer.text
    got = {row["name"]: row["value"] for row in answer.json()["values"]}
    assert got.get("DB_URL") in ("parent", "own"), got


async def test_delete_after_inherit_does_not_hide_the_parent(client, owner_headers, env_id, monkeypatch):
    h = owner_headers
    child = await _child(client, h, env_id)
    await _put(client, h, env_id, "K", "parent")
    await _put(client, h, child, "K", "own")
    gate = Gate("deleter")
    gate_async(monkeypatch, secrets_store, "delete_secret", gate)
    task = await _gated("deleter", client.delete(f"/api/environments/{child}/secret", headers=h, params={"name": "K"}), gate)
    answer = await client.post(f"/api/environments/{child}/secret/inherit", headers=h, json={"name": "K", "path": "/"})
    assert answer.status_code == 200, answer.text
    gate.release.set()
    assert (await task).status_code == 404
    assert (await _values(client, h, child))[("/", "K")] == "parent"


async def test_level_keeps_keys_without_a_value_and_takes_the_newest_version(client, owner_headers, env_id):
    h = owner_headers
    for value in ("1", "2", "3"):
        await _put(client, h, env_id, "A", value)
    await _put(client, h, env_id, "B", "x")
    await client.delete(f"/api/environments/{env_id}/secret", headers=h, params={"name": "B"})
    async with client._transport.app.state.session_factory() as session:
        rows, versions = await secrets_store._level(session, env_id)
        assert sorted(row.name for row in rows) == ["A", "B"]
        by_name = {row.name: versions[row.id] for row in rows}
        assert by_name["A"].version == 3 and by_name["B"].deleted


async def test_a_new_date_is_reminded_of_again(client, owner_headers, env_id, monkeypatch):
    told = []

    async def later(_factory, text):
        told.append(text)
        return True

    monkeypatch.setattr(lint_watch.alerts, "notify_later", later)
    h = owner_headers
    await _put(client, h, env_id, "TOKEN", "value")
    factory = client._transport.app.state.session_factory

    async def due(days, note=""):
        day = (datetime.now(timezone.utc) + timedelta(days=days)).date().isoformat()
        answer = await client.post(f"/api/environments/{env_id}/secret/meta", headers=h, json={"name": "TOKEN", "path": "/", "expires_at": day, "note": note})
        assert answer.status_code == 200, answer.text
        return await lint_watch.sweep_expiry(factory)

    assert await due(2) == 1
    assert await due(2, "only the note") == 0
    assert await due(12) == 1
    assert len(told) == 2
