"""Учетные записи людей.

Правило одно и работает во всех маршрутах: распоряжаться можно только тем, чья
роль СТРОГО ниже твоей, и выдать можно только роль строго ниже своей. Из него
следуют сразу три вещи, которые иначе пришлось бы проверять отдельно: нельзя
повысить себя, нельзя тронуть равного и нельзя завести себе преемника с теми же
правами, обойдя владельца.

Учетки не удаляются, а отключаются. Удаление увело бы за собой имя из журнала,
а журнал должен оставаться читаемым и через год: "кто в марте открывал прод" -
это вопрос про человека, которого уже нет в компании.
"""

import ipaddress
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from app import access, alerts, audit, machines, roles, secrets_store
from app.audit import to_utc
from app.db import bump_token_version
from app.deps import MaintainerUser, PanelAdminUser, SessionDep, lock_user, peer_ip
from app.models import MachineIdentity, SecretVersion, User
from app.security import MIN_PASSWORD_LEN, hash_password_async, verify_password_async

router = APIRouter(prefix="/users", tags=["users"])


class UserOut(BaseModel):
    id: int
    username: str
    role: str
    role_title: str
    disabled: bool
    totp_enabled: bool
    # Откуда пускать: адреса и подсети через пробел. Пусто - откуда угодно.
    allow_ips: str = ""
    # Отдельный результат проверки сохранённого уровня отключения.
    can_enable: bool | None = None
    created_at: str


class UserIn(BaseModel):
    username: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    password: str = Field(min_length=MIN_PASSWORD_LEN, max_length=256)
    role: str = Field(default=roles.VIEWER)


class UserChangedOut(UserOut):
    """Учетка после правки и то, что правка задела за ее пределами."""

    # Сколько серверов и кластеров перестали получать значения хотя бы из
    # одного окружения: учетку отключили или понизили, а их доступ держался
    # на ней (machines.resting_on).
    machines_stopped: int = 0
    clusters_stopped: int = 0
    # Сколько ее ожидающих правок снято: их ждали от прежней роли.
    proposals_withdrawn: int = 0


class DependentsOut(BaseModel):
    """Что встанет, если учетку отключить или понизить ниже ответственного:
    по этим числам интерфейс предупреждает до того, как нажали."""

    machines: int = 0
    clusters: int = 0
    proposals: int = 0


class UserPatch(BaseModel):
    role: str | None = None
    disabled: bool | None = None
    allow_ips: str | None = Field(default=None, max_length=500)
    new_password: str | None = Field(default=None, min_length=MIN_PASSWORD_LEN, max_length=256)


class PasswordReset(BaseModel):
    new_password: str = Field(min_length=MIN_PASSWORD_LEN, max_length=256)


def _out(u: User, actor: User | None = None) -> UserOut:
    return UserOut(
        id=u.id,
        username=u.username,
        role=u.role,
        role_title=roles.TITLES.get(u.role, u.role),
        disabled=u.disabled,
        totp_enabled=u.totp_enabled,
        allow_ips=u.allow_ips,
        can_enable=_may_enable(actor, u) if actor is not None and u.disabled else None,
        created_at=to_utc(u.created_at).isoformat() if u.created_at else "",
    )


def _require_outranks(actor: User, target: User) -> None:
    if not roles.outranks(actor.role, target.role):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "Распоряжаться можно только учётками с ролью ниже своей",
        )


def _require_grantable(actor: User, role: str) -> None:
    if role not in roles.ALL:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Неизвестная роль")
    if not roles.outranks(actor.role, role):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "Нельзя выдать роль вровень со своей или выше"
        )


COVER_DENIED = (
    "У этой учетной записи есть права, которых нет у вас: задать ей пароль может "
    "тот, у кого они тоже есть, или администратор панели"
)


async def _require_cover(session: SessionDep, actor: User, target: User) -> None:
    """Задать чужой пароль - значит войти под этим именем со всеми его правами.
    Поэтому можно только тому, кто и сам может все, что может эта учетка:
    иначе ответственный без доступа к проду входил бы туда через разработчика.
    То же правило, что у машин (machines_admin._require_reach)."""
    if roles.has_full_access(actor.role):
        return
    now = datetime.now(timezone.utc)
    mine = await access.policies_for(session, actor)
    theirs = await access.policies_for(session, target)
    # Права цели - наибольшие из доступных ей: второй фактор она включит, роль
    # ей повысят (access.potential).
    ghost = access.potential(target)
    # Сравнение во всех местах, где решение может меняться, а не в одной точке
    # на политику: запрет актора на папку внутри разрешения цели иначе не
    # виден, и через сброс пароля читалась закрытая папка.
    # Актор - как есть, без "включит второй фактор": сброс не спрашивает его
    # пароль, и чужая сессия ответственного без 2FA открывала бы права,
    # которые ему самому даются только со вторым фактором. Тот же подход, что
    # у машин (_require_reach). Включить 2FA себе и сбросить потом - можно.
    if not access.covers(
        mine,
        actor,
        theirs,
        lambda action, scope, at: access.decide(theirs, ghost, action, scope, at),
        access.ACTIONS,
        now,
    ):
        raise HTTPException(status.HTTP_403_FORBIDDEN, COVER_DENIED)


async def _fetch(session: SessionDep, user_id: int, *, lock: bool = False) -> User:
    target = await lock_user(session, user_id) if lock else await session.get(User, user_id)
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Учётная запись не найдена")
    return target


async def _lock_actor(session: SessionDep, user: User, request: Request) -> User:
    token_version = user.token_version
    current = await _fetch(session, user.id, lock=True)
    if current.disabled or current.token_version != token_version:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Учётная запись изменилась — войдите снова")
    if not machines.ip_allowed(current.allow_ips, peer_ip(request)):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Этой учётной записи не разрешён вход с вашего адреса")
    return current


async def _last_active_owner(session: SessionDep, target: User) -> bool:
    """Остался бы кто-то, кто может распоряжаться панелью, если тронуть этого?

    Сейчас до этой проверки не доходит: владельца не перевешивает никто, и
    _require_outranks отказывает раньше. Оставлена нарочно: правило "только
    строго ниже себя" могут однажды ослабить (владелец распоряжается
    владельцами), и тогда последнего владельца все так же нельзя будет
    отключить или разжаловать одним запросом.
    """
    if target.role != roles.OWNER or target.disabled:
        return False
    others = await session.scalar(
        select(func.count())
        .select_from(User)
        .where(User.role == roles.OWNER, User.disabled.is_(False), User.id != target.id)
    )
    return not others


ENABLE_DENIED = (
    "Эту учетную запись отключила роль выше вашей: включить ее может только роль не ниже"
)


def _require_may_enable(actor: User, target: User) -> None:
    """Включить отключенную учетку может только роль не ниже той, что ее
    отключила. Иначе ответственный возвращал бы человека, которого убрал
    владелец. У отключенных до 1.0.1 уровень не записан, и для них это
    владелец: кто их отключал, уже не узнать, а ошибиться в сторону "можно"
    здесь хуже."""
    if not _may_enable(actor, target):
        raise HTTPException(status.HTTP_403_FORBIDDEN, ENABLE_DENIED)


def _may_enable(actor: User, target: User) -> bool:
    level = target.disabled_by_level
    if level is None:
        level = roles.account_level(roles.OWNER)
    return roles.outranks(actor.role, target.role) and roles.account_level(actor.role) >= level


async def _stopping_machines(
    session: SessionDep, target: User, *, role: str | None, disabled: bool,
) -> list[MachineIdentity]:
    if not machines.may_vouch(target):
        return []
    if not disabled and (role is None or roles.level(role) >= roles.level(target.role)):
        return []
    return await machines.resting_on(session, target.username, next_role=None if disabled else role)


async def _pending_count(session: SessionDep, username: str) -> int:
    return await session.scalar(
        select(func.count())
        .select_from(SecretVersion)
        .where(
            SecretVersion.author == username,
            SecretVersion.status == secrets_store.STATUS_PENDING,
        )
    )


def _stopped(rows: list[MachineIdentity]) -> tuple[int, int]:
    """Серверы и кластеры среди машин: поды одного кластера - один кластер."""
    servers = sum(1 for m in rows if m.cluster_id is None)
    clusters = len({m.cluster_id for m in rows if m.cluster_id is not None})
    return servers, clusters


@router.get("/{user_id}/dependents", response_model=DependentsOut)
async def dependents(
    user_id: int, user: MaintainerUser, session: SessionDep, role: str | None = None,
) -> DependentsOut:
    """Последствия отключения или смены роли, если передана целевая роль."""
    target = await _fetch(session, user_id)
    _require_outranks(user, target)
    if role is not None:
        _require_grantable(user, role)
    servers, clusters = _stopped(
        await _stopping_machines(session, target, role=role, disabled=role is None)
    )
    return DependentsOut(
        machines=servers,
        clusters=clusters,
        proposals=await _pending_count(session, target.username),
    )


@router.get("", response_model=list[UserOut])
async def list_users(user: MaintainerUser, session: SessionDep) -> list[UserOut]:
    rows = await session.scalars(select(User).order_by(User.username))
    return [_out(u, user) for u in rows]


@router.post("", response_model=UserOut, status_code=status.HTTP_201_CREATED)
async def create_user(
    body: UserIn, request: Request, user: MaintainerUser, session: SessionDep
) -> UserOut:
    _require_grantable(user, body.role)
    exists = await session.scalar(select(User).where(User.username == body.username))
    if exists is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "Такой логин уже занят")
    password_hash = await hash_password_async(body.password)
    user = await _lock_actor(session, user, request)
    _require_grantable(user, body.role)
    created = User(
        username=body.username,
        password_hash=password_hash,
        role=body.role,
    )
    session.add(created)
    await audit.record(
        session,
        actor=user.username,
        action="user_created",
        target=body.username,
        detail=f"роль: {body.role}",
        ip=peer_ip(request),
    )
    await session.commit()
    if user.role == roles.ADMIN:
        # Учетка, пароль которой знает админ, переживает его понижение: о
        # ней владелец должен узнать сразу, а не из журнала потом.
        await alerts.notify(
            session,
            f"👤 Sekvyr: админ «{user.username}» создал учётную запись «{body.username}» (роль: {body.role})",
        )
    return _out(created)


@router.patch("/{user_id}", response_model=UserChangedOut)
async def update_user(
    user_id: int, body: UserPatch, request: Request, user: MaintainerUser, session: SessionDep
) -> UserChangedOut:
    user = await _lock_actor(session, user, request)
    # Иерархия - до блокировки цели: иначе младший, держа свою строку, ждал бы
    # строку старшего, пока тот ждет его строку, чтобы понизить, и база
    # обрывала бы одну из транзакций - то есть и само понижение.
    _require_outranks(user, await _fetch(session, user_id))
    target = await _fetch(session, user_id, lock=True)
    _require_outranks(user, target)
    changing_role = body.role is not None and body.role != target.role
    if changing_role:
        _require_grantable(user, body.role)
    promoting = changing_role and body.role == roles.ADMIN
    if body.new_password is not None and not promoting:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Новый пароль можно задать только при назначении админа")
    if promoting:
        # Раньше пароль младшей учётке мог задать другой сотрудник. Обновляем
        # его в той же транзакции, что и роль, не отключая настроенный 2FA.
        password = body.new_password
        if password is None or await verify_password_async(password, target.password_hash):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Для назначения админа нужен новый пароль")
        target.password_hash = await hash_password_async(password)

    stopping = await _stopping_machines(session, target, role=body.role, disabled=body.disabled is True)
    changes: list[str] = []
    withdraw = ""
    if changing_role:
        if await _last_active_owner(session, target):
            raise HTTPException(
                status.HTTP_409_CONFLICT, "Это последний владелец панели — роль не менять"
            )
        changes.append(f"роль: {target.role} → {body.role}")
        target.role = body.role
        # роль сменилась - прежние токены больше не отражают правду
        await bump_token_version(session, target)
        withdraw = "автору сменили роль"
    if body.disabled is not None and body.disabled != target.disabled:
        if body.disabled and await _last_active_owner(session, target):
            raise HTTPException(
                status.HTTP_409_CONFLICT, "Это последний владелец панели — не отключать"
            )
        if not body.disabled:
            _require_may_enable(user, target)
        changes.append("отключена" if body.disabled else "включена")
        target.disabled = body.disabled
        target.disabled_by_level = roles.account_level(user.role) if body.disabled else None
        if body.disabled:
            await bump_token_version(session, target)  # разлогинить сразу, а не по сроку токена
            withdraw = "автора отключили"

    if body.allow_ips is not None:
        fresh = " ".join(body.allow_ips.split())
        if fresh != target.allow_ips:
            # Проверяем разбираемость здесь, а не в момент входа: опечатка в
            # подсети иначе всплывет тем, что человек однажды не войдет, и
            # объяснить это будет некому.
            for entry in fresh.split():
                try:
                    ipaddress.ip_network(entry, strict=False)
                except ValueError:
                    raise HTTPException(
                        status.HTTP_400_BAD_REQUEST, f"Не разобрал адрес: {entry}"
                    ) from None
            changes.append(
                f"адреса: {target.allow_ips or 'откуда угодно'} → {fresh or 'откуда угодно'}"
            )
            target.allow_ips = fresh

    # Ожидающие правки снимаются: их ждали от того, кто выше прежней роли
    # автора, и отключенный или пересаженный автор не тот, кого ждали. Иначе
    # правку пониженного подтверждал бы равный ему по новой роли, а правка
    # отключенного висела бы, пока ее не примут по ошибке.
    # Окружения блокируем до журнала, как при обычной записи ключа.
    withdrawn = (
        await secrets_store.withdraw_pending_of(
            session, target.username, reviewer=user.username, note=withdraw
        )
        if withdraw
        else []
    )
    if changes:
        await audit.record(
            session,
            actor=user.username,
            action="user_updated",
            target=target.username,
            detail="; ".join(changes),
            ip=peer_ip(request),
        )
    for secret, version in withdrawn:
        await audit.record(
            session,
            actor=user.username,
            action="secret_rejected",
            target=f"{secret.environment_id}:{version.path_at}:{version.name_at}",
            detail=f"версия {version.version}, автор {version.author}: {withdraw}",
            ip=peer_ip(request),
        )
    await session.commit()
    servers, clusters = _stopped(stopping)
    return UserChangedOut(
        **_out(target, user).model_dump(),
        machines_stopped=servers,
        clusters_stopped=clusters,
        proposals_withdrawn=len(withdrawn),
    )


@router.post("/{user_id}/password", status_code=status.HTTP_204_NO_CONTENT)
async def reset_password(
    user_id: int,
    body: PasswordReset,
    request: Request,
    user: MaintainerUser,
    session: SessionDep,
) -> None:
    """Задать пароль подчиненной учетке - человек забыл свой. Прежние сессии
    закрываются, а сам факт остается в журнале: смена чужого пароля это доступ
    к чужому имени, и она не должна быть тихой."""
    target = await _fetch(session, user_id)
    _require_outranks(user, target)
    password_hash = await hash_password_async(body.new_password)
    # Пока считался хеш, могли отозвать сессию автора или изменить роль цели.
    user = await _lock_actor(session, user, request)
    target = await _fetch(session, user_id, lock=True)
    _require_outranks(user, target)
    await _require_cover(session, user, target)
    target.password_hash = password_hash
    await bump_token_version(session, target)
    await audit.record(
        session,
        actor=user.username,
        action="user_password_reset",
        target=target.username,
        ip=peer_ip(request),
    )
    await session.commit()
    # Заданный чужой пароль - вход под чужим именем, и знать об этом должен не
    # только журнал: тот, кто его задал, мог войти и сам.
    await alerts.notify(
        session, f"Sekvyr: {user.username} задал пароль учетной записи {target.username}"
    )


@router.post("/{user_id}/2fa/reset", response_model=UserOut)
async def reset_totp(
    user_id: int, request: Request, user: PanelAdminUser, session: SessionDep
) -> UserOut:
    """Снять второй фактор с чужой учетки: человек потерял телефон.

    Только администратор панели и только учетке ниже себя. Своим паролем человек входит
    дальше без кода и включает второй фактор заново. Прежние сессии
    закрываются, а сброс остается в журнале и уходит оповещением: без второго
    фактора учетка держится на одном пароле, и тихим это быть не должно.
    Второй фактор владельца снимает только аварийный сброс из .env.
    """
    user = await _lock_actor(session, user, request)
    # Иерархия - до блокировки цели: иначе младший, держа свою строку, ждал бы
    # строку старшего, пока тот ждет его строку, чтобы понизить, и база
    # обрывала бы одну из транзакций - то есть и само понижение.
    _require_outranks(user, await _fetch(session, user_id))
    target = await _fetch(session, user_id, lock=True)
    _require_outranks(user, target)
    if not target.totp_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "Второй фактор не включен")
    target.totp_enabled = False
    target.totp_secret = ""
    target.totp_last_counter = 0
    await bump_token_version(session, target)
    await audit.record(
        session,
        actor=user.username,
        action="totp_disabled",
        target=target.username,
        detail="сброшен владельцем" if user.role == roles.OWNER else "сброшен админом",
        ip=peer_ip(request),
    )
    await session.commit()
    await alerts.notify(
        session,
        f"Sekvyr: {user.username} снял второй фактор с учетной записи {target.username}",
    )
    return _out(target)
