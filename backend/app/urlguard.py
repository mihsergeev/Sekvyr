"""Проверка адресов вебхуков и источников переноса секретов."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from urllib.parse import urlparse

import httpx


class UrlNotAllowed(ValueError):
    """Адрес не годится для исходящего запроса панели."""


# Общее адресное пространство провайдеров (RFC 6598): для ipaddress оно не
# частное, но и не интернет. В нем же метаданные Alibaba Cloud.
_SHARED = ipaddress.ip_network("100.64.0.0/10")
# Метаданные облаков вне link-local: Alibaba Cloud и IPv6 у AWS.
_METADATA = frozenset(ipaddress.ip_address(a) for a in ("100.100.100.200", "fd00:ec2::254"))


def _address(ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Адрес из строки резолвера; IPv4 внутри IPv6 (::ffff:a.b.c.d) - как сам
    IPv4, иначе петля в такой записи проверялась бы как обычный IPv6."""
    addr = ipaddress.ip_address(ip.split("%", 1)[0])
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _is_global(ip: str) -> bool:
    try:
        addr = _address(ip)
    except ValueError:
        return False
    return not (
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
        or addr in _SHARED
    )


def _port(parsed) -> int | None:
    try:
        return parsed.port
    except ValueError as exc:
        raise UrlNotAllowed("в адресе не разобрать порт") from exc


async def _outbound_target(raw: str) -> tuple[httpx.URL, list[str]]:
    try:
        url = httpx.URL(raw.strip())
    except httpx.InvalidURL as exc:
        raise UrlNotAllowed("в адресе не разобрать имя хоста или порт") from exc
    if url.scheme != "https":
        raise UrlNotAllowed(
            "адрес должен начинаться с https:// — иначе оповещения уйдут открытым текстом"
        )
    host = url.raw_host.decode("ascii")
    if not host:
        raise UrlNotAllowed("в адресе не разобрать имя хоста")
    port = url.port
    if port is not None and not 1 <= port <= 65535:
        raise UrlNotAllowed("в адресе не разобрать порт")

    # Литеральный адрес проверяем без резолва.
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if not _is_global(host):
            raise UrlNotAllowed("адреса внутренних сетей недопустимы")
        return url, [host]

    loop = asyncio.get_running_loop()
    try:
        async with asyncio.timeout(5):
            infos = await loop.getaddrinfo(host, port or 443, type=socket.SOCK_STREAM)
    except UnicodeError as exc:
        # Пустая метка (a..b) или метка длиннее 63 символов: имя не кодируется
        # в IDNA, и это ошибка адреса, а не сбой панели.
        raise UrlNotAllowed("в адресе не разобрать имя хоста") from exc
    except OSError as exc:
        detail = exc.strerror or str(exc)
        raise UrlNotAllowed(f"имя «{host}» не резолвится" + (f": {detail}" if detail else "")) from exc
    if not infos:
        raise UrlNotAllowed(f"имя «{host}» не резолвится")
    # Все адреса имени должны быть публичными: имя, отдающее и публичный, и
    # внутренний адрес, иначе проезжает проверку по счастливой случайности.
    addresses = list(dict.fromkeys(info[4][0] for info in infos))
    for address in addresses:
        if not _is_global(address):
            raise UrlNotAllowed(f"имя «{host}» указывает на внутренний адрес {address}")
    return url, addresses


async def check_outbound_url(raw: str) -> None:
    """Проверка до сохранения, чтобы сразу показать ошибку в настройке."""
    if raw.strip():
        await _outbound_target(raw)


async def post_webhook(raw: str, body: dict, *, timeout: float, trusted: bool) -> httpx.Response:
    """Для адресов из панели соединяемся с проверенным IP, сохраняя имя для TLS."""
    if trusted:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as http:
            return await http.post(raw, json=body)

    async with asyncio.timeout(timeout):
        url, addresses = await _outbound_target(raw)
        # Даем следующему адресу шанс, если выбранный маршрут недоступен.
        attempt_timeout = httpx.Timeout(timeout, connect=min(3.0, timeout))
        async with httpx.AsyncClient(timeout=attempt_timeout, follow_redirects=False, trust_env=False) as http:
            for index, address in enumerate(addresses):
                try:
                    return await http.post(
                        url.copy_with(host=address),
                        json=body,
                        headers={"Host": url.netloc.decode("ascii")},
                        extensions={"sni_hostname": url.raw_host.decode("ascii")},
                    )
                except (httpx.ConnectError, httpx.ConnectTimeout):
                    if index == len(addresses) - 1:
                        raise
    raise RuntimeError("Нет проверенного адреса для вебхука")


def _is_panel_side(ip: str) -> bool:
    """Адрес, где источника переноса быть не может, а ответ бывает ценен:
    петля (изнутри контейнера это сама панель), link-local с метаданными облака
    (169.254.169.254), служебные адреса облаков, широковещание."""
    try:
        addr = _address(ip)
    except ValueError:
        return True
    return (
        addr.is_loopback
        or addr.is_link_local
        or addr.is_unspecified
        or addr.is_multicast
        or addr in _METADATA
    )


async def check_source_url(raw: str) -> None:
    """Адрес Vault или Infisical, откуда переносят секреты.

    Источник почти всегда стоит внутри периметра, поэтому частные сети здесь
    разрешены, в отличие от вебхуков. Закрыто только то, где Vault быть не
    может. Имя, которое не резолвится, пропускаем: запрос по нему никуда не
    уйдет, а ошибку человеку понятнее увидеть ту, что вернет сам поход.
    Для источников переноса остается риск смены DNS между проверкой и запросом.
    Тело чужого ответа панель при этом не пересказывает
    (importers._detail), так что такой обход дает только "есть ли там что-то".
    """
    try:
        parsed = urlparse((raw or "").strip())
    except ValueError as exc:
        raise UrlNotAllowed("в адресе не разобрать имя хоста") from exc
    if parsed.scheme not in ("http", "https"):
        raise UrlNotAllowed("адрес источника должен начинаться с http:// или https://")
    host = parsed.hostname
    if not host:
        raise UrlNotAllowed("в адресе не разобрать имя хоста")
    port = _port(parsed)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(host, port or 443)
        except UnicodeError as exc:
            raise UrlNotAllowed("в адресе не разобрать имя хоста") from exc
        except OSError:
            return
        addresses = [info[4][0] for info in infos]
    else:
        addresses = [host]
    if any(_is_panel_side(ip) for ip in addresses):
        raise UrlNotAllowed("адрес источника ведет в саму панель или к служебным адресам облака")
