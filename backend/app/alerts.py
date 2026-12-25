"""Оповещения: Telegram и вебхук.

Панель с секретами молчать не должна. События, ради которых это написано, -
не "нагрузка выросла", а "кто-то распечатал сейф", "вход заблокирован после
серии неудачных попыток", "собран аварийный архив со всеми значениями". Такие
вещи узнают вовремя или не узнают вовсе.

Два решения, которые стоит объяснить.

**Настройки лежат в базе открытым текстом, а не под корневым ключом.** Соблазн
зашифровать токен велик, но тогда панель, поднявшаяся запертой, не сможет
сказать об этом ни одному человеку: чтобы прочитать токен, ей нужен ключ,
которого у нее нет. Оповещение "панель заперта и ждет долей" важнее, чем
защита токена бота от того, кто и так добрался до базы. Токен бота - не ключ от
секретов, а право писать в один чат.

**Отправка не мешает делу.** Любая ошибка канала гасится и пишется в лог: не
доставленное оповещение не должно откатывать транзакцию, из-за которой оно
возникло. Обратная сторона - оповещения не гарантированы, и на них нельзя
строить учет; для учета есть журнал.
"""

from __future__ import annotations

import asyncio
import html
import logging

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app import settings_store, urlguard
from app.config import Settings, get_settings

log = logging.getLogger("sekvyr.alerts")

# Итог последней настоящей отправки: True - дошло во все каналы, False - хотя
# бы в один не дошло, None - отправок еще не было. Вебхук не проверить, не
# послав сообщения, поэтому о его поломке пульс узнает только отсюда.
last_delivery: bool | None = None

TELEGRAM_TOKEN = "alert_telegram_token"
TELEGRAM_CHAT = "alert_telegram_chat"
WEBHOOK = "alert_webhook"
AUDIT_WEBHOOK = "audit_webhook"
EDITABLE = {
    "telegram_token": TELEGRAM_TOKEN,
    "telegram_chat": TELEGRAM_CHAT,
    "webhook": WEBHOOK,
    "audit_webhook": AUDIT_WEBHOOK,
}


def configured_in_env(settings: Settings) -> dict[str, str]:
    configured = {
        "telegram_token": settings.alert_telegram_token,
        "telegram_chat": settings.alert_telegram_chat,
        "telegram_api": settings.alert_telegram_api,
        "webhook": settings.alert_webhook,
        "audit_webhook": settings.audit_webhook,
    }
    return {field: value for field, raw in configured.items() if (value := raw.strip())}


async def get_config(session: AsyncSession, settings: Settings | None = None) -> dict:
    """Действующие настройки: `.env` имеет приоритет перед настройками панели.

    Значения из окружения - это то же, чем пользуются скрипты обслуживания
    (`ops/backup.sh`, `ops/panel-watchdog.sh`): сторож должен уметь позвать на
    помощь, когда панели уже нет и спросить настройки не у кого.
    """
    settings = settings or get_settings()
    stored = await settings_store.get_keys(session, *EDITABLE.values())
    configured = {field: stored.get(key, "") for field, key in EDITABLE.items()}
    configured["telegram_api"] = ""
    return {**configured, **configured_in_env(settings)}


async def set_config(
    session: AsyncSession,
    updates: dict[str, str],
) -> None:
    for field, value in updates.items():
        await settings_store.upsert(session, EDITABLE[field], value)


def enabled(cfg: dict) -> bool:
    return bool((cfg.get("telegram_token") and cfg.get("telegram_chat")) or cfg.get("webhook"))


def delivery_error(exc: Exception) -> str:
    """URL и ответ получателя могут содержать реквизиты интеграции."""
    if isinstance(exc, httpx.HTTPStatusError):
        return f"HTTP {exc.response.status_code}"
    return type(exc).__name__


def _telegram_html(text: str, link: str) -> str:
    """В Telegram слово "Sekvyr" становится ссылкой на панель."""
    safe = html.escape(text)
    anchor = f'<a href="{html.escape(link, quote=True)}">Sekvyr</a>'
    return safe.replace("Sekvyr", anchor, 1)


# Предел Telegram - 4096 единиц UTF-16. Текст длиннее он отвергает целиком, и
# сообщение, собранное из имен ключей, не уходило бы никогда.
TELEGRAM_UNITS = 4000


def _telegram_cut(text: str) -> str:
    raw = text.encode("utf-16-le", "replace")
    if len(raw) <= TELEGRAM_UNITS * 2:
        return text
    return raw[: TELEGRAM_UNITS * 2].decode("utf-16-le", "ignore") + "…"


async def send(cfg: dict, text: str, link: str = "") -> list[str]:
    """Шлет текст во все настроенные каналы. Возвращает список ошибок."""
    global last_delivery
    errors: list[str] = []
    settings = get_settings()
    token, chat = cfg.get("telegram_token"), cfg.get("telegram_chat")
    if token and chat:
        # Реквизит бота передаётся только штатному Telegram API или зеркалу сервера.
        base = (settings.alert_telegram_api.strip() or "https://api.telegram.org").rstrip("/")
        url = f"{base}/bot{token}/sendMessage"
        payload: dict = {"chat_id": chat, "disable_web_page_preview": True}
        short = _telegram_cut(text)
        if link:
            payload["text"] = _telegram_html(short, link)
            payload["parse_mode"] = "HTML"
        else:
            payload["text"] = short
        try:
            async with httpx.AsyncClient(timeout=10, follow_redirects=False) as http:
                response = await http.post(url, json=payload)
                response.raise_for_status()
        except Exception as exc:  # noqa: BLE001 - оповещение не роняет дело
            message = delivery_error(exc)
            errors.append(f"Telegram: {message}")
            log.warning("оповещение в Telegram не ушло: %s", message)

    if cfg.get("webhook"):
        try:
            body: dict = {"text": text}
            if link:
                body["link"] = link
            response = await urlguard.post_webhook(
                cfg["webhook"], body, timeout=10, trusted=cfg["webhook"] == settings.alert_webhook.strip()
            )
            response.raise_for_status()
        except Exception as exc:  # noqa: BLE001
            message = delivery_error(exc)
            errors.append(f"Вебхук: {message}")
            log.warning("оповещение в вебхук не ушло: %s", message)
    last_delivery = not errors
    return errors


# Отправки, идущие в фоне: ссылка держится, пока задача не кончится, иначе
# сборщик мусора мог бы снять ее на полпути.
_background: set[asyncio.Task] = set()


async def _send_quietly(cfg: dict, text: str) -> None:
    try:
        await send(cfg, text, get_settings().panel_url)
    except Exception:  # noqa: BLE001
        log.warning("оповещение не отправлено", exc_info=True)


async def notify(session: AsyncSession, text: str) -> None:
    """Разовое оповещение по ходу обработки запроса. Ошибки гасятся.

    Сессия здесь только чтобы прочитать настройки: ничего не пишем и не
    коммитим - вызывающий может быть в середине своей транзакции.

    Сама отправка идет в фоне. Вызывающий держит блокировки окружений и
    журнала, а канал может отвечать по 10 секунд: при лежащем Telegram каждая
    правка прода останавливала все, что пишет журнал, включая чтения агентов.
    """
    try:
        cfg = await get_config(session)
        if not enabled(cfg):
            return
    except Exception:  # noqa: BLE001
        log.warning("оповещение не отправлено", exc_info=True)
        return
    task = asyncio.create_task(_send_quietly(cfg, text))
    _background.add(task)
    task.add_done_callback(_background.discard)


async def notify_later(session_factory, text: str) -> bool:
    """То же, но со своей сессией - для фоновых задач и старта панели.

    Возвращает, дошло ли сообщение хоть в один канал (или каналов нет вовсе:
    тогда и доставлять нечего). Разовые оповещения ставят отметку "сказано"
    только после доставки: иначе тревога, отправленная в лежащий канал, не
    повторялась никогда.
    """
    try:
        async with session_factory() as session:
            cfg = await get_config(session)
        if not enabled(cfg):
            return True
        channels = int(bool(cfg.get("telegram_token") and cfg.get("telegram_chat"))) + int(
            bool(cfg.get("webhook"))
        )
        errors = await send(cfg, text, get_settings().panel_url)
        return len(errors) < channels
    except Exception:  # noqa: BLE001
        log.warning("фоновое оповещение не отправлено", exc_info=True)
        return False
