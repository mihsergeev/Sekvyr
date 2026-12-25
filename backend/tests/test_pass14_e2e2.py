"""Third review: a large E2E2 snapshot must not stop the panel for everybody."""
import json
import threading

import pytest

from app import e2e2

from tests.test_e2e2 import add_reader, machine_for, register_view, vectors


@pytest.mark.parametrize("raw", [
    b"[" * 17 + b"]" * 17,
    b"[" + b"1," * 32768 + b"1]",
    b"[" + b"[]," * 16384 + b"[]]",
    b'{"a":"\\"',
    b'{"a":"' + b'\\"' * 100_000,
    b'"\\',
    b'["\\ud800"]',
])
def test_structure_limits(raw):
    with pytest.raises(e2e2.Rejected) as caught:
        e2e2.load(raw, e2e2.MAX_ENVELOPE)
    assert caught.value.reason == "InvalidJSON"


@pytest.mark.parametrize("value", [
    [[[[[[[[[[[[[[["deep"]]]]]]]]]]]]]]],
    {"a": "[" * 100 + "{" * 100 + ",:" * 40_000},
    {"a": 'quote " and slash \\', "b": "\\\\\"", "c": "\n\u2028"},
    ["x"] * 4096,
])
def test_brackets_and_commas_inside_strings_are_not_structure(value):
    assert e2e2.load(json.dumps(value).encode(), e2e2.MAX_ENVELOPE) == value


async def test_snapshot_is_checked_outside_the_event_loop(client, owner_headers, env_id, monkeypatch):
    view = (await register_view(client, owner_headers, env_id))["context"]["view_id"]
    machine, machine_headers = await machine_for(client, owner_headers, env_id)
    await add_reader(client, owner_headers, machine, machine_headers, view)
    snapshot, _ = vectors()
    threads = []
    original = e2e2.validate_envelope

    def watched(*args, **kwargs):
        threads.append(threading.get_ident())
        return original(*args, **kwargs)

    monkeypatch.setattr(e2e2, "validate_envelope", watched)
    path = f"/api/e2e2/views/{view}/envelopes"
    assert (await client.post(path, headers=owner_headers, json=snapshot["envelope"])).status_code == 201
    digest = snapshot["envelope_hash"]
    machine_path = f"/api/v1/machine/e2e2/views/{view}"
    assert (await client.get(f"{machine_path}/envelopes/{digest}", headers=machine_headers)).status_code == 200
    assert (await client.get(f"{machine_path}/reader-wrap", params={"envelope_hash": digest}, headers=machine_headers)).status_code == 200
    assert len(threads) == 3 and threading.get_ident() not in threads
