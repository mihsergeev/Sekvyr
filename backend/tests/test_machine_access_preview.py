import base64
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from app import e2e2, machines, roles
from app.models import (
    E2E2EpochReaderGrant, E2E2ReaderGrant, E2E2View, Environment, Group, GroupMember,
    MachineIdentity, Policy, User,
)
from tests.pass11_helpers import _factory


def _machine(name: str) -> MachineIdentity:
    return MachineIdentity(name=name, client_id=name, secret_hash="", created_by="owner")


def _read_policy(machine: MachineIdentity, env_id: int, creator: str) -> Policy:
    return Policy(
        subject_type="machine", subject_id=machine.id, environment_id=env_id,
        actions="list,read", created_by=creator,
    )


async def _stopping(session, next_role: str | None = None) -> set[str]:
    return {machine.name for machine in await machines.resting_on(
        session, "admin-preview", next_role=next_role
    )}


async def test_role_preview_uses_group_scope_and_current_second_factor(client, env_id):
    async with _factory(client)() as session:
        admin = User(username="admin-preview", role=roles.ADMIN, password_hash="")
        group = Group(name="prod-operators")
        dependent = _machine("dependent")
        redundant = _machine("redundant")
        session.add_all([admin, group, dependent, redundant])
        await session.flush()
        session.add_all([
            GroupMember(user_id=admin.id, group_id=group.id),
            Policy(
                subject_type="group", subject_id=group.id, environment_id=env_id,
                actions="list,read", require_2fa=True,
            ),
            _read_policy(dependent, env_id, admin.username),
            _read_policy(redundant, env_id, admin.username),
            _read_policy(redundant, env_id, "owner"),
        ])
        await session.commit()

        assert await _stopping(session, roles.MAINTAINER) == {"dependent"}
        assert admin.role == roles.ADMIN
        assert not admin.totp_enabled

        admin.totp_enabled = True
        await session.commit()
        assert await _stopping(session, roles.MAINTAINER) == set()
        assert await _stopping(session) == {"dependent"}

        session.add(Policy(
            subject_type="user", subject_id=admin.id, environment_id=env_id,
            actions="read", effect="deny", path_prefix="/restricted",
        ))
        await session.commit()
        assert await _stopping(session, roles.MAINTAINER) == {"dependent"}


async def test_role_preview_compares_active_e2e2_readers(client, env_id):
    key = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint,
    )
    public_key = base64.b64encode(key).decode()
    fingerprint = e2e2.node_fingerprint(public_key)

    async with _factory(client)() as session:
        env = await session.get(Environment, env_id)
        admin = User(username="admin-preview", role=roles.ADMIN, password_hash="")
        view = E2E2View(
            id=str(uuid.uuid4()), realm_uuid=str(uuid.uuid4()), project_id=env.project_id,
            environment_id=env_id, project_uuid=str(uuid.uuid4()),
            environment_uuid=str(uuid.uuid4()), log_uuid=str(uuid.uuid4()),
            publisher_keys="{}", read_key_epoch="2", publisher_policy_epoch="1",
            created_by="owner",
        )
        readers = {name: _machine(name) for name in (
            "legacy-reader", "epoch-reader", "new-grant-by-owner", "expired-epoch",
            "missing-node-key", "policy-granted-by-admin", "no-reader-grant",
        )}
        for name, machine in readers.items():
            if name != "missing-node-key":
                machine.public_key = public_key
        session.add_all([admin, view, *readers.values()])
        await session.flush()

        def grant(model, name: str, creator: str, epoch: str = "2"):
            return model(
                view_id=view.id, machine_id=readers[name].id, recipient_fingerprint=fingerprint,
                canonical_wrapper="{}", read_key_epoch=epoch, publisher_policy_epoch="1",
                created_by=creator,
            )

        for name, machine in readers.items():
            creator = admin.username if name in {"policy-granted-by-admin", "no-reader-grant"} else "owner"
            session.add(_read_policy(machine, env_id, creator))
        session.add_all([
            grant(E2E2ReaderGrant, "legacy-reader", admin.username),
            grant(E2E2EpochReaderGrant, "epoch-reader", admin.username),
            grant(E2E2ReaderGrant, "new-grant-by-owner", admin.username),
            grant(E2E2EpochReaderGrant, "new-grant-by-owner", "owner"),
            grant(E2E2EpochReaderGrant, "expired-epoch", admin.username, epoch="1"),
            grant(E2E2ReaderGrant, "missing-node-key", admin.username),
            grant(E2E2ReaderGrant, "policy-granted-by-admin", "owner"),
        ])
        await session.commit()

        assert await _stopping(session, roles.MAINTAINER) == {
            "legacy-reader", "epoch-reader", "policy-granted-by-admin",
        }

        session.add(Policy(
            subject_type="user", subject_id=admin.id, environment_id=env_id, actions="list,read",
        ))
        await session.commit()
        assert await _stopping(session, roles.MAINTAINER) == set()
