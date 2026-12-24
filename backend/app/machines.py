"""Машинные личности: токены, белый список адресов, права.

Отдельный модуль, а не часть `security.py`: у машин другой жизненный цикл
(секрет живет годами, токен - минуты), другой способ отзыва (версия токена у
самой личности) и другая модель угроз - машина не забудет пароль, но её токен
может уехать в лог сборки.

Права машины - те же политики, что у людей, с одним отличием: машине можно
выдать только чтение. Это не настройка, а свойство конструкции, и его держит
`ops/selfcheck.py`.
"""

from __future__ import annotations

import ipaddress
import re
import secrets
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone

import jwt
from sqlalchemy import Select, and_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app import access, e2e2, roles
from app.access import Scope
from app.models import (
    Cluster, E2E2EpochReaderGrant, E2E2ReaderGrant, E2E2View, Environment,
    MachineIdentity, Policy, User,
)

# Машине доступны только эти действия. Список короткий и намеренно жесткий:
# `write`, `delete`, `rotate` и `approve` не выдаются в принципе, даже если
# кто-то попробует сохранить такую политику через API.
MACHINE_ACTIONS = (access.LIST, access.READ)

# Токен машины живет минуты: он ездит в заголовках сборок и попадает в логи
# чаще, чем хотелось бы. Долгоживущий здесь - секрет, и он остается на машине.
TOKEN_TTL_MINUTES = 15

_PREFIX = "machine:"

People = dict[str, tuple[User | None, list[Policy]]]
ReaderGrant = tuple[int, int, str, str]


def new_credentials() -> tuple[str, str]:
    """Пара "идентификатор + секрет". Секрет показывается ровно один раз."""
    return f"skv-{secrets.token_hex(8)}", secrets.token_urlsafe(36)


def token_subject(machine: MachineIdentity) -> str:
    return _PREFIX + machine.client_id


def create_token(machine: MachineIdentity, jwt_secret: str) -> tuple[str, int]:
    """Короткий токен доступа и его срок в секундах."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": token_subject(machine),
        "mid": machine.id,
        "ver": machine.token_version,
        "iat": now,
        "exp": now + timedelta(minutes=TOKEN_TTL_MINUTES),
    }
    return jwt.encode(payload, jwt_secret, algorithm="HS256"), TOKEN_TTL_MINUTES * 60


def decode_token(token: str, jwt_secret: str) -> dict | None:
    """Payload машинного токена или None. Токен человека сюда не пройдет: у
    него нет приставки `machine:`, и это единственное место, где они
    различаются."""
    try:
        payload = jwt.decode(token, jwt_secret, algorithms=["HS256"])
    except jwt.PyJWTError:
        return None
    sub = payload.get("sub")
    if not isinstance(sub, str) or not sub.startswith(_PREFIX):
        return None
    return payload


def ip_allowed(allow_ips: str, ip: str) -> bool:
    """Пустой список означает "откуда угодно".

    Список читается слева направо, поддерживает и адрес, и подсеть. Строка,
    которую не удалось разобрать, не пропускает никого: тихо считать её "всеми"
    значило бы превращать опечатку в открытую дверь.
    """
    entries = allow_ips.split()
    if not entries:
        return True
    try:
        peer = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for entry in entries:
        try:
            if peer in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


def alive(machine: MachineIdentity, now: datetime | None = None) -> bool:
    moment = now or datetime.now(timezone.utc)
    if machine.disabled:
        return False
    if machine.expires_at is None:
        return True
    expires = machine.expires_at
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    return expires > moment


async def policies_for(session: AsyncSession, machine: MachineIdentity) -> list[Policy]:
    rows = await session.scalars(
        select(Policy).where(
            Policy.subject_type == "machine", Policy.subject_id == machine.id
        )
    )
    return list(rows)


async def _person(session: AsyncSession, username: str, people: People) -> tuple[User | None, list[Policy]]:
    if username not in people:
        user = await session.scalar(select(User).where(User.username == username))
        people[username] = (user, await access.policies_for(session, user) if user else [])
    return people[username]


def may_vouch(user: User | None) -> bool:
    """Может ли человек отвечать за доступ машины: учетка есть, не отключена и
    роль не ниже ответственного. Те же условия, что у токена подключения
    (api/machine.py, _creator_still_may): заводят машины и выдают им права
    ответственный и выше."""
    if user is None or user.disabled:
        return False
    return roles.level(user.role) >= roles.level(roles.MAINTAINER)


def _reads_all(
    user: User, user_policies: list[Policy], policy: Policy, denies: list[Policy], now: datetime
) -> bool:
    """Читает ли человек сейчас все, что машине открывает эта политика (с
    учетом запретов самой машины). Сравнение во всех местах, где решение
    может меняться, как в access.covers, но только в момент "сейчас": право
    машины проверяется на каждом обращении и кончается вместе с правом того,
    кто его выдал."""
    if roles.has_full_access(user.role):
        return True
    target = [policy, *denies]
    pairs = {(p.project_id, p.environment_id) for p in [*user_policies, *target]}
    paths = access.interesting_paths([*user_policies, *target], [])
    for project_id, env_id in pairs:
        for path in paths:
            scope = Scope(project_id=project_id, environment_id=env_id, path=path)
            for action in MACHINE_ACTIONS:
                if decide(target, action, scope, now) and not access.decide(
                    user_policies, user, action, scope, now
                ):
                    return False
    return True


async def effective_policies(
    session: AsyncSession,
    machine: MachineIdentity,
    *,
    people: People | None = None,
    policies: list[Policy] | None = None,
) -> list[Policy]:
    """Политики машины, которые действуют сейчас.

    Право машины держится на людях. Разрешение действует, пока тот, кто его
    выдал, может выдать его и сейчас: учетка не отключена, роль не ниже
    ответственного и сам читает все, что выдал. Иначе отключенный или
    лишенный окружения человек продолжал бы читать его через свою машину.
    Кроме того, машина не получает ничего, если отключен или понижен тот, кто
    ее завел (у него ее секрет), а у машины за подом - тот, кто завел ее
    кластер (он распоряжается ключами кластера). Запреты действуют всегда.

    people - общий на один запрос словарь учеток с их политиками: список
    серверов спрашивает об одних и тех же людях для каждой машины.
    policies - политики машины, если они уже прочитаны.
    """
    if policies is None:
        policies = await policies_for(session, machine)
    return await _effective_policies(
        session, machine, policies,
        people if people is not None else {}, datetime.now(timezone.utc),
    )


async def _effective_policies(
    session: AsyncSession,
    machine: MachineIdentity,
    policies: list[Policy],
    people: People,
    now: datetime,
    projected_user: User | None = None,
) -> list[Policy]:

    async def person(name: str) -> tuple[User | None, list[Policy]]:
        user, user_policies = await _person(session, name, people)
        if projected_user is not None and name == projected_user.username:
            user = projected_user
        return user, user_policies

    denies = [p for p in policies if p.effect != "allow"]
    keepers = [machine.created_by]
    if machine.cluster_id is not None:
        cluster = await session.get(Cluster, machine.cluster_id)
        keepers.append(cluster.created_by if cluster else "")
    for name in keepers:
        user, _ = await person(name)
        if not may_vouch(user):
            return denies
    out = list(denies)
    for policy in policies:
        if policy.effect != "allow":
            continue
        user, user_policies = await person(policy.created_by)
        if may_vouch(user) and _reads_all(user, user_policies, policy, denies, now):
            out.append(policy)
    return out


async def _active_readers(
    session: AsyncSession, affected: Select[tuple[int]]
) -> dict[int, list[ReaderGrant]]:
    """Действующие по эпохам назначения E2E2; новая запись имеет приоритет."""
    epoch = E2E2EpochReaderGrant
    legacy = E2E2ReaderGrant
    current_epoch = and_(
        epoch.view_id == E2E2View.id,
        epoch.read_key_epoch == E2E2View.read_key_epoch,
        epoch.publisher_policy_epoch == E2E2View.publisher_policy_epoch,
    )
    epoch_readers = (
        select(
            epoch.machine_id, E2E2View.project_id, E2E2View.environment_id,
            epoch.created_by, epoch.recipient_fingerprint,
        )
        .join(E2E2View, current_epoch)
        .where(epoch.machine_id.in_(affected))
    )
    legacy_readers = (
        select(
            legacy.machine_id, E2E2View.project_id, E2E2View.environment_id,
            legacy.created_by, legacy.recipient_fingerprint,
        )
        .join(E2E2View, legacy.view_id == E2E2View.id)
        .where(
            legacy.machine_id.in_(affected),
            legacy.read_key_epoch == E2E2View.read_key_epoch,
            legacy.publisher_policy_epoch == E2E2View.publisher_policy_epoch,
            ~select(epoch.machine_id)
            .where(current_epoch, epoch.machine_id == legacy.machine_id)
            .exists(),
        )
    )
    by_machine: dict[int, list[ReaderGrant]] = {}
    for machine_id, project_id, env_id, creator, fingerprint in await session.execute(
        epoch_readers.union_all(legacy_readers)
    ):
        by_machine.setdefault(machine_id, []).append((project_id, env_id, creator, fingerprint))
    return by_machine


def _ordinary_access_lost(
    before: list[Policy], after: list[Policy], environments: Iterable[tuple[int, int]], now: datetime
) -> bool:
    after_ids = {policy.id for policy in after}
    removed = [
        policy for policy in before
        if policy.effect == "allow" and policy.id not in after_ids and access.alive(policy, now)
    ]
    if not removed:
        return False
    # Сравниваем права на папки, чтобы два одинаковых разрешения не давали
    # предупреждение, если после смены роли остается одно из них.
    paths = access.interesting_paths(before + after, [])
    for project_id, env_id in environments:
        if not any(
            p.project_id in (None, project_id) and p.environment_id in (None, env_id)
            for p in removed
        ):
            continue
        for path in paths:
            scope = Scope(project_id=project_id, environment_id=env_id, path=path)
            if any(
                decide(before, action, scope, now) and not decide(after, action, scope, now)
                for action in MACHINE_ACTIONS
            ):
                return True
    return False


async def _e2e2_access_lost(
    session: AsyncSession,
    machine: MachineIdentity,
    readers: list[ReaderGrant],
    before: list[Policy],
    after: list[Policy],
    projected: User,
    people: People,
    now: datetime,
) -> bool:
    if not readers:
        return False
    try:
        node = e2e2.node_fingerprint(machine.public_key)
    except e2e2.Rejected:
        return False
    for project_id, env_id, creator, fingerprint in readers:
        if node != fingerprint:
            continue
        grantor, user_policies = await _person(session, creator, people)

        def eligible(policies: list[Policy], user: User | None) -> bool:
            if user is None or not may_vouch(user):
                return False
            return reads_whole(policies, project_id, env_id, now) and access.covers_whole_with_policies(
                user_policies, user, access.READ, project_id, env_id, [], now,
            )

        if eligible(before, grantor) and not eligible(
            after, projected if creator == projected.username else grantor
        ):
            return True
    return False


async def resting_on(
    session: AsyncSession, username: str, *, next_role: str | None = None
) -> list[MachineIdentity]:
    """Машины, которые потеряют доступ после смены роли или отключения человека."""
    target = await session.scalar(select(User).where(User.username == username))
    if target is None or not may_vouch(target) or target.role == next_role:
        return []
    projected = User(
        username=username, role=target.role if next_role is None else next_role,
        disabled=next_role is None, totp_enabled=target.totp_enabled,
    )
    granted = select(Policy.subject_id).where(
        Policy.subject_type == "machine", Policy.created_by == username
    )
    clusters = select(Cluster.id).where(Cluster.created_by == username)
    wrapped = select(E2E2ReaderGrant.machine_id).where(E2E2ReaderGrant.created_by == username)
    epoch_wrapped = select(E2E2EpochReaderGrant.machine_id).where(
        E2E2EpochReaderGrant.created_by == username
    )
    affected = select(MachineIdentity.id).where(
        (MachineIdentity.created_by == username)
        | MachineIdentity.id.in_(granted)
        | MachineIdentity.cluster_id.in_(clusters)
        | MachineIdentity.id.in_(wrapped)
        | MachineIdentity.id.in_(epoch_wrapped)
    )
    now = datetime.now(timezone.utc)
    rows = await session.scalars(
        select(MachineIdentity).where(MachineIdentity.id.in_(affected)).order_by(MachineIdentity.id)
    )
    live = [machine for machine in rows if alive(machine, now)]
    if not live:
        return []
    environments = (await session.execute(
        select(Environment.project_id, Environment.id).where(
            ~select(E2E2View.id).where(E2E2View.environment_id == Environment.id).exists(),
        )
    )).all()
    readers = await _active_readers(session, affected)
    people: People = {username: (target, await access.policies_for(session, target))}
    out: list[MachineIdentity] = []
    for machine in live:
        policies = await policies_for(session, machine)
        before = await _effective_policies(session, machine, policies, people, now)
        after = await _effective_policies(
            session, machine, policies, people, now, projected_user=projected,
        )
        if _ordinary_access_lost(before, after, environments, now) or await _e2e2_access_lost(
            session, machine, readers.get(machine.id, []), before, after, projected, people, now
        ):
            out.append(machine)
    return out


def decide(policies: list[Policy], action: str, scope: Scope, now: datetime) -> bool:
    """Решение для машины по уже загруженным политикам."""
    if action not in MACHINE_ACTIONS:
        return False
    matched = [p for p in policies if access.alive(p, now) and access.matches(p, action, scope)]
    if any(p.effect == "deny" for p in matched):
        return False
    return any(p.effect == "allow" for p in matched)


def reads_whole(
    policies: list[Policy], project_id: int, env_id: int, now: datetime
) -> bool:
    """Читает ли машина все пути окружения, как требуется для цельного E2E2."""
    return all(
        decide(policies, access.READ, Scope(project_id, env_id, path), now)
        for path in access.interesting_paths(policies, [])
    )


async def allowed(
    session: AsyncSession, machine: MachineIdentity, action: str, scope: Scope
) -> bool:
    """Разрешено ли машине действие. Владельца-исключения здесь нет: машина не
    бывает владельцем панели, и "все можно" для нее не существует."""
    return decide(
        await effective_policies(session, machine), action, scope, datetime.now(timezone.utc)
    )


async def place_check(
    session: AsyncSession, machine: MachineIdentity, action: str, project_id: int, env_id: int
) -> access.PlaceCheck:
    """Решатель по путям окружения для машины: запрет на папку в машинной
    политике должен действовать и в выдаче окружения целиком."""
    policies = await effective_policies(session, machine)
    now = datetime.now(timezone.utc)
    cache: dict[str, bool] = {}

    def check(path: str) -> bool:
        if path not in cache:
            cache[path] = decide(
                policies, action, Scope(project_id=project_id, environment_id=env_id, path=path), now
            )
        return cache[path]

    return check


async def sees_anything(
    session: AsyncSession, machine: MachineIdentity, action: str, project_id: int, env_id: int
) -> bool:
    """Есть ли у машины право хоть на одну папку окружения. Политика только на
    /app раньше не давала ничего: проверялся корень."""
    policies = await effective_policies(session, machine)
    now = datetime.now(timezone.utc)
    return any(
        decide(policies, action, Scope(project_id=project_id, environment_id=env_id, path=path), now)
        for path in access.interesting_paths(policies, [])
    )


# Адрес панели из запроса - только если он выглядит как адрес. Без
# SEKVYR_PANEL_URL его берут из заголовка Host, а дальше он попадает в
# install.sh и команду установки, которые выполняет root на ноде: кавычка или
# $( ) в Host при кеширующем прокси перед панелью стали бы чужой командой.
_PANEL_ADDRESS = re.compile(
    r"https?://(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252})|\[[0-9A-Fa-f:.]{2,45}\])(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~/-]*)?"
)


def panel_address(configured: str, base_url: str) -> str | None:
    """Адрес панели для команд установки или None, если он сомнителен."""
    panel = (configured or base_url).rstrip("/")
    return panel if _PANEL_ADDRESS.fullmatch(panel) else None
