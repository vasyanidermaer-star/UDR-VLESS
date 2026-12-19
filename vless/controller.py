"""Read-only inventory from the local UniFi Network integration API."""
import fcntl
import hashlib
import hmac
import http.client
import ipaddress
import json
import re
import ssl
import threading
import time
import uuid

from . import certificates, config, routeconfig

FILE = "unifi-clients.json"
CERTIFICATE = certificates.DIRECTORY / "unifi-core.crt"
PORT = 443
ROOT = "/proxy/network/integration/v1/sites"
MAX_PAGE = 1024 * 1024
MAX_CLIENTS = 4096
_lock = threading.Lock()
_cache = {}


class Unavailable(ValueError):
    """Only these bounded messages about the controller can be returned to users."""


def _site(value):
    if isinstance(value, str) and len(value) == 36:
        try:
            if str(uuid.UUID(value)) == value.lower():
                return value.lower()
        except ValueError:
            pass
    raise Unavailable("Укажите UUID площадки UniFi.")


def _key(value):
    if not isinstance(value, str) or not re.fullmatch(r"[!-~]{12,512}", value):
        raise Unavailable("Проверьте ключ API UniFi.")
    return value


def settings(directory=config.BASE):
    data = config.read(directory / FILE, {})
    if data == {}:
        return {}
    if not isinstance(data, dict) or set(data) != {"key", "site"}:
        raise Unavailable("Проверьте настройки доступа к контроллеру.")
    return {"site": _site(data["site"]), "key": _key(data["key"])}


def _pin():
    end = "-----END CERTIFICATE-----"
    pem = CERTIFICATE.read_text(encoding="ascii").partition(end)[0] + end + "\n"
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cadata=pem)
    context.check_hostname = False  # Exact leaf below, even for a non-IP SAN.
    context.verify_flags |= getattr(ssl, "VERIFY_X509_PARTIAL_CHAIN", 0)
    return context, ssl.PEM_cert_to_DER_cert(pem)


def _request(pin, key, path, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    context, leaf = pin
    conn = http.client.HTTPSConnection("127.0.0.1", PORT, context=context, timeout=min(3, remaining))
    conn.auto_open = False
    try:
        conn.connect()
        if not hmac.compare_digest(conn.sock.getpeercert(binary_form=True), leaf):
            raise Unavailable("Сертификат API отличается от сертификата UniFi на UDR.")
        conn.request("GET", path, headers={"Accept": "application/json", "X-API-Key": key})
        response = conn.getresponse()
        if response.status in (401, 403):
            raise Unavailable("UniFi отклонил ключ или доступ к списку клиентов.")
        if response.status != 200 or response.headers.get_content_type() != "application/json":
            raise Unavailable("Локальный API UniFi не вернул список клиентов.")
        raw = response.read(MAX_PAGE + 1)
        if len(raw) > MAX_PAGE:
            raise Unavailable("Ответ UniFi превышает допустимый размер.")
        return json.loads(raw)
    finally:
        conn.close()


def _list(pin, key, path, limit, deadline):
    offset = 0
    for _ in range(64):
        size = min(limit, 100)
        page = _request(pin, key, path + f"?offset={offset}&limit={size}", deadline)
        if (not isinstance(page, dict) or not isinstance(page.get("data"), list)
                or any(type(page.get(k)) is not int for k in ("offset", "count", "totalCount"))
                or page["offset"] != offset or page["count"] != len(page["data"])
                or not 0 <= page["count"] <= size or offset + page["count"] > page["totalCount"]
                or (not page["count"] and offset != page["totalCount"])):
            raise Unavailable("Неожиданный формат списка UniFi.")
        if page["totalCount"] > limit:
            if path == ROOT:
                raise Unavailable("Доступно несколько площадок. Укажите UUID площадки UniFi.")
            raise Unavailable("Слишком много клиентов UniFi.")
        yield from page["data"]
        offset += page["count"]
        if offset == page["totalCount"]:
            return
    raise Unavailable("Превышено число страниц ответа UniFi.")


def _fetch(key, site):
    deadline = time.monotonic() + 7
    try:
        pin = _pin()
        if not site:
            sites = list(_list(pin, key, ROOT, 1, deadline))
            if not sites or not isinstance(sites[0], dict):
                raise Unavailable("Нет доступной площадки UniFi.")
            site = _site(sites[0].get("id"))
        names = {}
        for record in _list(pin, key, ROOT + "/" + _site(site) + "/clients", MAX_CLIENTS, deadline):
            if not isinstance(record, dict):
                continue
            mac, name, address = (record.get(field) for field in ("macAddress", "name", "ipAddress"))
            if not isinstance(mac, str) or not routeconfig.MAC.fullmatch(mac):
                continue
            if (not isinstance(name, str) or not name.isprintable() or not 1 <= len(name) <= 128
                    or name.strip() in ("", "-", "*", "localhost") or key in name):
                continue
            if address is not None:
                try:
                    if not isinstance(address, str) or str(ipaddress.IPv4Address(address)) != address:
                        continue
                except ValueError:
                    continue
            value = (address, name.strip())
            previous = names.setdefault(mac.lower(), value)
            if previous != value:
                names[mac.lower()] = None  # Conflicting assignments are never guessed.
        return site, {mac: value for mac, value in names.items() if value}
    except Unavailable:
        raise
    except (OSError, ValueError, RecursionError, http.client.HTTPException):
        raise Unavailable("Не удалось получить имена. Проверьте локальный API и сертификат UniFi.") from None


def _id(data):
    return hashlib.sha256((data["site"] + "\n" + data["key"]).encode()).digest()


def _remember(directory, data, names, error=""):
    _cache.clear()
    _cache[directory] = (_id(data), time.monotonic() + (10 if error else 60), names, error)


def _summary(data, names=None, error=""):
    result = {"enabled": bool(data), "site": data.get("site", "")}
    if names is not None:
        result.update(count=len(names), error=error)
    return result


def view(directory=config.BASE, force=False):
    """Keep aliases in memory only. Do not fetch them in the forwarding loop."""
    with _lock:
        data = settings(directory)
        if not data:
            _cache.pop(directory, None)
            return {}, _summary(data)
        cached = _cache.get(directory)
        if not force and cached and cached[0] == _id(data) and cached[1] > time.monotonic():
            return cached[2], _summary(data, *cached[2:])
        error = ""
        try:
            _, names = _fetch(**data)
        except Unavailable as exc:
            if force:
                raise
            names, error = {}, str(exc)
        if settings(directory) != data:
            return {}, _summary(settings(directory))
        _remember(directory, data, names, error)
        return names, _summary(data, names, error)


def control(fields, directory=config.BASE):
    action = fields.get("operation")
    if set(fields) == {"operation"} and action == "status":
        return _summary(settings(directory))
    if set(fields) == {"operation"} and action == "refresh":
        return view(directory, force=True)[1]
    original = config.read(directory / FILE, {})
    if set(fields) == {"operation"} and action == "off":
        data, names = {}, None
    elif set(fields) == {"operation", "key", "site"} and action == "enable":
        key = _key(fields["key"])
        site = "" if fields["site"] == "" else _site(fields["site"])
        site, names = _fetch(key, site)
        data = {"key": key, "site": site}
    else:
        raise Unavailable("Выберите действие для локального API UniFi.")
    with _lock, (directory / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if original != config.read(directory / FILE, {}):
            raise Unavailable("Настройки изменились. Повторите операцию.")
        config.save(directory / FILE, data)
        _cache.pop(directory, None)
        if data:
            _remember(directory, data, names)
    return _summary(data, names)
