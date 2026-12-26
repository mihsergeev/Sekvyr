"""Fourth review of the panel: regressions for the confirmed findings."""
import asyncio

import pytest
from sqlalchemy import select, update

from app import crypto, envkeys, ratelimit, sealbox, secrets_store
from app.api import vault
from app.models import Secret, SecretVersion

from tests.pass11_helpers import _project_id, _user


@pytest.fixture
def session_factory(client):
    return client._transport.app.state.session_factory


@pytest.mark.parametrize("name", ["prod\n", "stage\n"])
async def test_environment_name_has_no_line_break(client, owner_headers, env_id, name):
    pid = await _project_id(client, owner_headers)
    r = await client.post(f"/api/projects/{pid}/environments", headers=owner_headers, json={"name": name})
    assert r.status_code == 400


async def test_project_name_has_no_line_break(client, owner_headers):
    r = await client.post("/api/projects", headers=owner_headers, json={"slug": "twin\n"})
    assert r.status_code == 400


@pytest.mark.parametrize("path", ["/db\u200b", "/\u202ebd", "/db\ufeff", "/db\x9b31m", "/d\u2060b"])
async def test_folder_has_nothing_invisible(client, owner_headers, env_id, path):
    r = await client.put(f"/api/environments/{env_id}/secrets", headers=owner_headers,
                         json={"name": "K", "value": "v", "path": path})
    assert r.status_code == 400


async def _deny(client, headers, path, uid, pid):
    return await client.post("/api/policies", headers=headers, json={
        "subject_type": "user", "subject_id": uid, "project_id": pid,
        "actions": ["list", "read"], "path_prefix": path, "effect": "deny"})


@pytest.mark.parametrize("path", ["/private\u200b", "/private\n", "/private ", "/private\u2060"])
async def test_policy_on_an_impossible_folder_is_refused(client, owner_headers, env_id, path):
    pid = await _project_id(client, owner_headers)
    uid = await _user(client, owner_headers, "dev1", "developer")
    assert (await _deny(client, owner_headers, path, uid, pid)).status_code == 400
    assert (await _deny(client, owner_headers, "/private", uid, pid)).status_code == 201


async def test_policy_on_a_folder_of_an_older_panel_is_accepted(
    client, owner_headers, env_id, session_factory, monkeypatch
):
    """Папку с невидимым символом могла завести прежняя версия: закрыть ее можно."""
    pid = await _project_id(client, owner_headers)
    uid = await _user(client, owner_headers, "dev1", "developer")
    with monkeypatch.context() as old:
        old.setattr(secrets_store, "check_path", lambda path: None)
        r = await client.put(f"/api/environments/{env_id}/secrets", headers=owner_headers,
                             json={"name": "K", "value": "v", "path": "/old\u200b"})
        assert r.status_code == 200
    async with session_factory() as session:
        assert await session.scalar(select(Secret.path)) == "/old\u200b"
    assert (await _deny(client, owner_headers, "/old\u200b", uid, pid)).status_code == 201


async def test_root_key_survives_a_connection_lost_during_commit(
    client, owner_headers, unsealed, session_factory, tmp_path, monkeypatch
):
    """The database is still finishing the commit while the panel already has an
    error: the only copy of the new key must stay."""
    old, new = sealbox.root_from_env(unsealed, ""), crypto.new_key()
    path = tmp_path / "root.key"
    path.write_text(unsealed)
    sealbox.stage_key_file(path, new)
    box = sealbox.SealBox()
    box.set_root(old)
    box.begin_rotation(old, new)

    async with session_factory() as other, session_factory() as session:
        await envkeys.lock_material(other, exclusive=True)
        generation = (await sealbox.read_meta(other)).generation + 1
        await envkeys.rewrap_for_new_root(other, old, new, generation)
        await sealbox.rewrap_root(other, new, generation)

        async def lost():
            raise ConnectionError("simulated")

        monkeypatch.setattr(session, "commit", lost)
        answer = asyncio.create_task(vault._commit_root_rotation(session, box, new, path))
        await asyncio.sleep(0.5)
        assert not answer.done()
        await other.commit()
        await answer
    assert box.root() == new and sealbox.read_key_file(path) == new


async def test_attempts_from_the_future_do_not_lock(session_factory):
    now = 1_800_000_000.0
    async with session_factory() as session:
        for _ in range(ratelimit.MAX_FAILURES):
            await ratelimit.record_failure(session, "192.0.2.1", now=now + 86400)
        assert await ratelimit.is_locked(session, "192.0.2.1", now=now + 86400)
        assert not await ratelimit.is_locked(session, "192.0.2.1", now=now)
        await ratelimit.record_failure(session, "192.0.2.1", now=now)
        assert not await ratelimit.is_locked(session, "192.0.2.1", now=now + 86400)


@pytest.mark.parametrize("damage", [{"ciphertext": "A" * 21}, {"nonce": ""}])
async def test_a_damaged_row_does_not_cost_the_whole_archive(
    client, owner_headers, env_id, session_factory, damage
):
    for name in ("GOOD", "BAD"):
        assert (await client.put(f"/api/environments/{env_id}/secrets", headers=owner_headers,
                                 json={"name": name, "value": "v"})).status_code == 200
    async with session_factory() as session:
        await session.execute(update(SecretVersion).where(SecretVersion.name_at == "BAD").values(**damage))
        await session.commit()
        lost = []
        values = await secrets_store.values_of(
            session, client._transport.app.state.sealbox, env_id, {}, lost=lost)
    assert list(values.values()) == ["v"] and [secret.name for secret in lost] == ["BAD"]
