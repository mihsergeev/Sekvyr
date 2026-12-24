"""Перенос секретов из Infisical и Vault: сначала предпросмотр, потом запись.

Два шага здесь не формальность. Импорт чужого набора ключей поверх рабочего
окружения - самый быстрый способ незаметно испортить прод, поэтому панель
сначала показывает, что она увидела на той стороне и что случится с каждым
ключом, и только потом переносит. По умолчанию существующие значения не
трогаются вовсе.

Реквизиты источника живут внутри запроса и никуда не сохраняются: панель не
должна становиться вторым местом, где лежит доступ к старому хранилищу. Поэтому
и предпросмотр, и перенос ходят в источник заново - это дешевле, чем хранить
чужой токен "на пару минут".
"""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select

from app import access, audit, importers, roles, secrets_store, urlguard
from app.api.secrets import refuse_below_threshold
from app.deps import (
    MaintainerUser,
    SessionDep,
    UnsealedBox,
    bearer_scheme,
    get_current_user,
    get_unsealed_box,
    min_level,
    peer_ip,
)
from app.models import E2E2View, Environment

router = APIRouter(prefix="/migrate", tags=["migrate"])

INFISICAL = "infisical"
VAULT = "vault"
MAX_ITEMS = importers.MAX_ITEMS
# Предел на весь поход в источник, секунд. TIMEOUT в importers действует на
# каждое чтение отдельно, и источник, отдающий по байту, держал бы запрос вечно.
# Меньше proxy_read_timeout nginx (300 с), чтобы человек увидел причину.
FETCH_LIMIT = 240


class SourceIn(BaseModel):
    """Откуда берем. Реквизиты не сохраняются: они живут ровно один запрос."""

    source: str = Field(pattern=f"^({INFISICAL}|{VAULT})$")
    url: str = Field(min_length=1, max_length=300)
    # Infisical: пара машинной личности (Universal Auth).
    client_id: str = Field(default="", max_length=200)
    client_secret: str = Field(default="", max_length=300)
    workspace_id: str = Field(default="", max_length=120)
    environment: str = Field(default="", max_length=64)
    secret_path: str = Field(default="/", max_length=200)
    # Vault: токен и раздел KV.
    token: str = Field(default="", max_length=500)
    mount: str = Field(default="secret", max_length=120)
    path: str = Field(default="", max_length=200)


class PreviewIn(SourceIn):
    environment_id: int
    # Куда класть то, что на той стороне лежало в корне.
    target_path: str = Field(default="/", max_length=200)


class ApplyIn(PreviewIn):
    # По умолчанию существующее не трогаем: молча переписанный прод - это то,
    # ради чего здесь вообще два шага.
    overwrite: bool = False


class RowOut(BaseModel):
    path: str
    name: str
    # Что случится при переносе: "создать", "обновить", "совпадает",
    # "записать" (в папке, где человеку не видно ключей, и потому не сказано,
    # есть ли такой) или "пропустить" (тогда в reason - почему).
    action: str
    reason: str = ""
    # Длина значения вместо самого значения: предпросмотр не должен
    # превращаться в способ посмотреть чужие секреты мимо прав на чтение.
    size: int


class PreviewOut(BaseModel):
    total: int
    create: int
    update: int
    same: int
    write: int = 0
    skip: int = 0
    note: str = ""
    rows: list[RowOut] = []


class ApplyOut(BaseModel):
    created: int
    updated: int
    skipped: list[str] = []


class ProjectsIn(BaseModel):
    url: str = Field(min_length=1, max_length=300)
    client_id: str = Field(min_length=1, max_length=200)
    client_secret: str = Field(min_length=1, max_length=300)
    # Куда собираются переносить: право на поход в чужую сеть то же, что у
    # самого переноса.
    environment_id: int


class ProjectOut(BaseModel):
    id: str
    name: str
    environments: list[str] = []


async def _guard(session: SessionDep, user, environment_id: int) -> Environment:
    env = await session.get(Environment, environment_id)
    if env is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Окружение не найдено")
    await access.require(
        session,
        user,
        access.WRITE,
        access.Scope(project_id=env.project_id, environment_id=env.id, path="/"),
    )
    if await session.scalar(select(E2E2View.id).where(E2E2View.environment_id == env.id).limit(1)):
        from app.e2e2 import Rejected
        raise Rejected("UpgradeRequired", 409)
    if await secrets_store.is_e2e(session, env.id):
        # Проверка до похода в источник: иначе панель сначала вытянула бы
        # открытые значения к себе и только потом отказалась бы их класть.
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "у проекта шифрование в браузере: перенести в него открытые значения "
            "нельзя, запечатать их некому",
        )
    return env


async def _readable(session, user, env: Environment, folder: str) -> bool:
    """Можно ли человеку знать, совпадает ли значение с тем, что уже лежит.

    Перенос требует только права записи. Без этой проверки ответ "совпадает"
    превращал предпросмотр в способ угадывать чужое значение: источник человек
    задает сам, и каждая догадка проверялась бы молча, без записи в журнал.
    """
    return await access.allowed(
        session,
        user,
        access.READ,
        access.Scope(project_id=env.project_id, environment_id=env.id, path=folder),
    )


async def _listable(session, user, env: Environment, folder: str) -> bool:
    """Можно ли человеку знать, есть ли в папке такой ключ.

    Запись в папку бывает без права видеть ее ключи. Тогда "создать" и
    "обновить" в предпросмотре отвечали бы молча и без журнала на вопрос,
    есть ли там ключ с подсунутым именем.
    """
    return await access.allowed(
        session,
        user,
        access.LIST,
        access.Scope(project_id=env.project_id, environment_id=env.id, path=folder),
    )


async def _require_folders(session, user, env: Environment, folders: set[str]) -> None:
    """Право записи на каждую папку, куда ляжет перенос.

    Источник раскладывает ключи по папкам сам, и запрет на папку иначе
    обходился бы переносом. Предпросмотр требует того же: про папку, куда
    человек писать не может, ему незачем знать ничего.
    """
    for folder in sorted(folders):
        await access.require(
            session,
            user,
            access.WRITE,
            access.Scope(project_id=env.project_id, environment_id=env.id, path=folder),
        )


def _problem(folder: str, name: str) -> str:
    """Почему ключ не переносится, или пусто. Та же проверка, что у записи:
    предпросмотр не должен обещать "создать" там, где перенос пропустит."""
    try:
        secrets_store.check_name(name)
        secrets_store.check_path(folder)
    except secrets_store.BadName as exc:
        return "недопустимая папка" if str(exc).startswith("папка") else "недопустимое имя"
    return ""


def _folder(target_path: str, item_path: str) -> str:
    """Куда ляжет ключ: путь источника внутрь выбранной папки панели."""
    base = secrets_store.normalize_path(target_path or "/")
    tail = secrets_store.normalize_path(item_path or "/")
    if tail == "/":
        return base
    return secrets_store.normalize_path(base.rstrip("/") + tail)


async def _fetch_apart(
    request: Request, session: SessionDep, box, body: PreviewIn
) -> tuple[object, Environment, importers.Fetched]:
    """Поход в источник без соединения с базой и заново проверенные права.

    Скорость ответа выбирает тот, кто задал адрес. Пока соединение и блокировка
    учетки держались все это время, полтора десятка медленных предпросмотров
    занимали весь пул, админа нельзя было отключить до конца его переноса, а
    перенос отключенного человека все равно записывался.
    """
    await session.commit()
    try:
        async with asyncio.timeout(FETCH_LIMIT):
            fetched = await _fetch(body)
    except TimeoutError as exc:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST, "источник отвечает слишком долго, сузьте путь"
        ) from exc
    session.expire_all()
    user = await get_current_user(request, await bearer_scheme(request), session)
    await min_level(roles.LEVELS[roles.MAINTAINER])(user)
    await get_unsealed_box(box)
    return user, await _guard(session, user, body.environment_id), fetched


async def _source(url: str) -> None:
    try:
        await urlguard.check_source_url(url)
    except urlguard.UrlNotAllowed as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc


BAD_TEXT = "недопустимые символы"


def _clean(text: str) -> str:
    return text.encode("utf-8", "replace").decode("utf-8")


async def _fetch(body: SourceIn) -> importers.Fetched:
    fetched = await _fetch_raw(body)
    # Половина суррогатной пары (JSON "\ud800") в UTF-8 не кодируется: ни
    # зашифровать, ни записать такую строку нельзя. Один такой ключ не повод
    # ронять весь перенос, он идет в пропущенные.
    for item in fetched.items:
        try:
            f"{item.path}{item.name}{item.value}".encode()
        except UnicodeEncodeError:
            item.path, item.name, item.value = _clean(item.path), _clean(item.name), ""
            item.skip = BAD_TEXT
    return fetched


async def _fetch_raw(body: SourceIn) -> importers.Fetched:
    await _source(body.url)
    try:
        if body.source == INFISICAL:
            if not (body.client_id and body.client_secret):
                raise importers.SourceError("нужны идентификатор и секрет машинной личности")
            if not (body.workspace_id and body.environment):
                raise importers.SourceError("нужны проект и окружение Infisical")
            token = await importers.infisical_login(
                body.url, body.client_id, body.client_secret
            )
            return await importers.infisical_fetch(
                body.url,
                token,
                workspace_id=body.workspace_id,
                environment=body.environment,
                secret_path=body.secret_path or "/",
            )
        if not body.token:
            raise importers.SourceError("нужен токен Vault")
        return await importers.vault_fetch(
            body.url, body.token, mount=body.mount, path=body.path
        )
    except importers.SourceError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc


@router.post("/infisical/projects", response_model=list[ProjectOut])
async def infisical_projects(
    body: ProjectsIn, user: MaintainerUser, session: SessionDep
) -> list[ProjectOut]:
    """Проекты Infisical, которые видит эта личность: чтобы не искать
    идентификатор проекта руками в чужом интерфейсе."""
    await _guard(session, user, body.environment_id)
    # Соединение с базой не ждет чужой сервер, а после него база не нужна.
    await session.commit()
    try:
        async with asyncio.timeout(FETCH_LIMIT):
            await _source(body.url)
            token = await importers.infisical_login(body.url, body.client_id, body.client_secret)
            rows = await importers.infisical_projects(body.url, token)
    except TimeoutError as exc:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST, "источник отвечает слишком долго, сузьте путь"
        ) from exc
    except importers.SourceError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    return [ProjectOut(**row) for row in rows]


async def _values_now(
    session, box, env_id: int, places: set[tuple[str, str]]
) -> dict[tuple[str, str], str]:
    """Что окружение отдает по этим ключам сейчас, с учетом наследования.

    Как у импорта: перенос без перезаписи не должен ставить свое значение
    поверх родительского, а ключ, у которого есть только ожидающая правка,
    действующего значения не имеет - его здесь нет. Прочие ключи окружения не
    открываются."""
    memo: dict = {}
    only = {
        secret.id
        for secret, _level in await secrets_store.effective_list(session, env_id, memo)
        if (secret.path, secret.name) in places
    }
    return await secrets_store.values_of(session, box, env_id, memo, only=only)


@router.post("/preview", response_model=PreviewOut)
async def preview(
    body: PreviewIn,
    request: Request,
    user: MaintainerUser,
    session: SessionDep,
    box: UnsealedBox,
) -> PreviewOut:
    """Что панель увидела на той стороне и что случится с каждым ключом."""
    await _guard(session, user, body.environment_id)
    user, env, fetched = await _fetch_apart(request, session, box, body)
    if len(fetched.items) > MAX_ITEMS:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            f"на той стороне {len(fetched.items)} ключей — это больше предела "
            f"({MAX_ITEMS}); сузьте путь",
        )
    await _require_folders(
        session, user, env, {_folder(body.target_path, item.path) for item in fetched.items}
    )

    # Право - по папке, а не по ключу: у тысяч ключей папок единицы.
    folders = {_folder(body.target_path, item.path) for item in fetched.items}
    listable = {f for f in folders if await _listable(session, user, env, f)}
    readable = {f for f in folders if await _readable(session, user, env, f)}
    now = await _values_now(
        session,
        box,
        body.environment_id,
        {
            (folder, item.name)
            for item in fetched.items
            if (folder := _folder(body.target_path, item.path)) in listable
            and not (item.skip or _problem(folder, item.name))
        },
    )

    rows: list[RowOut] = []
    create = update = same = write = skip = 0
    for item in fetched.items:
        folder = _folder(body.target_path, item.path)
        reason = item.skip or _problem(folder, item.name)
        if reason:
            rows.append(
                RowOut(path=folder, name=item.name, action="пропустить", reason=reason, size=0)
            )
            skip += 1
            continue
        if folder not in listable:
            action = "записать"
            write += 1
            rows.append(RowOut(path=folder, name=item.name, action=action, size=len(item.value)))
            continue
        current = now.get((folder, item.name))
        if current is None:
            action = "создать"
            create += 1
        elif folder in readable and current == item.value:
            action = "совпадает"
            same += 1
        else:
            action = "обновить"
            update += 1
        rows.append(RowOut(path=folder, name=item.name, action=action, size=len(item.value)))

    return PreviewOut(
        total=len(rows),
        create=create,
        update=update,
        same=same,
        write=write,
        skip=skip,
        note=fetched.note,
        rows=sorted(rows, key=lambda r: (r.path, r.name)),
    )


@router.post("/apply", response_model=ApplyOut)
async def apply(
    body: ApplyIn,
    request: Request,
    user: MaintainerUser,
    session: SessionDep,
    box: UnsealedBox,
) -> ApplyOut:
    """Перенос. Значения в журнал не попадают - только сколько их было."""
    env = await _guard(session, user, body.environment_id)
    await refuse_below_threshold(session, user, env)
    user, env, fetched = await _fetch_apart(request, session, box, body)
    await refuse_below_threshold(session, user, env)
    if len(fetched.items) > MAX_ITEMS:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "слишком много ключей — сузьте путь")
    await _require_folders(
        session, user, env, {_folder(body.target_path, item.path) for item in fetched.items}
    )

    created = updated = 0
    skipped: list[str] = []
    # Как у импорта: "уже есть" решается под блокировкой, иначе ключ, заведенный
    # руками, пока перенос ждал, перезаписывался переносом без перезаписи.
    await secrets_store.lock_env(session, body.environment_id)
    folders = {_folder(body.target_path, item.path) for item in fetched.items}
    readable = {f for f in folders if await _readable(session, user, env, f)}
    now = await _values_now(
        session,
        box,
        body.environment_id,
        {(_folder(body.target_path, i.path), i.name) for i in fetched.items if not i.skip},
    )
    rows: dict[tuple[str, str], str] = {}
    for item in fetched.items:
        folder = _folder(body.target_path, item.path)
        if item.skip:
            # Источник не отдал значение: переносить нечего, а заглушка вместо
            # пароля в проде хуже отсутствующего ключа.
            what = BAD_TEXT if item.skip == BAD_TEXT else "нет значения"
            skipped.append(f"{item.name} ({what})")
            continue
        place = (folder, item.name)
        current = now.get(place)
        alive = current is not None
        if alive and folder in readable and current == item.value:
            # Одинаковое значение - не повод плодить версию: история должна
            # показывать изменения, а не факт запуска переноса. И в пропущенные
            # такой ключ не идет: "пропущено 40" о совпадающих значениях звучит
            # тревожно ровно там, где ничего не произошло.
            continue
        if alive and not body.overwrite:
            skipped.append(item.name)
            continue
        what = _problem(folder, item.name)
        if what:
            # В Vault имя поля и путь могут быть любыми. Один такой ключ не
            # повод ронять весь перенос: он попадает в пропущенные с
            # объяснением, и объяснение говорит, что именно не так.
            skipped.append(f"{item.name} ({what})")
            continue
        rows[place] = now[place] = item.value
        if alive:
            updated += 1
        else:
            created += 1
    try:
        await secrets_store.set_values(
            session,
            box,
            env_id=body.environment_id,
            rows=rows,
            author=user.username,
            comment=f"перенос из {body.source}",
        )
    except secrets_store.SealedValueRequired as exc:
        # Перенести открытые значения в проект с шифрованием в браузере
        # нельзя: их некому запечатать - ключа проекта у сервера нет.
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc

    await audit.record(
        session,
        actor=user.username,
        action="secrets_migrated",
        target=str(env.id),
        detail=f"из {body.source}: создано {created}, обновлено {updated}, "
        f"пропущено {len(skipped)}",
        ip=peer_ip(request),
    )
    await session.commit()
    return ApplyOut(created=created, updated=updated, skipped=sorted(skipped)[:50])
