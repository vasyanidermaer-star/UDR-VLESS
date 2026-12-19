"""Named API credentials and the limited operations exposed to integrations."""
import fcntl
import hashlib
import hmac
import re
import secrets
import time

from . import config, events, metrics, pbr, priority, profile_control, profiles

FILE = "api-tokens.json"
SCOPES = ("read", "control")
NAME = re.compile(r"[a-z][a-z0-9_-]{0,30}")
AUTH = re.compile(r"Bearer (udrv1_[A-Za-z0-9_-]{43})")
MAX_TOKENS = 32


def _check_name(name):
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise ValueError("Укажите имя токена. Начните со строчной буквы, до 31 знака a–z, 0–9, _ и -.")


def records(directory=config.BASE):
    rows = config.read(directory / FILE, {})
    if not isinstance(rows, dict) or len(rows) > MAX_TOKENS:
        raise ValueError("Повреждён список токенов API.")
    for name, row in rows.items():
        _check_name(name)
        if (not isinstance(row, dict) or set(row)-{"compat","permanent","extended"} != {"sha256", "scope", "issued", "expires"}
                or "extended" in row and (row["extended"] is not True or row.get("compat") is not True)
                or "compat" in row and row["compat"] is not True or "permanent" in row and row["permanent"] is not True
                or row["scope"] not in SCOPES or not isinstance(row["sha256"], str)
                or not re.fullmatch(r"[a-f0-9]{64}", row["sha256"])
                or type(row["issued"]) is not int or row["issued"] <= 0):
            raise ValueError("Проверьте запись токена API.")
        if row.get("permanent"):
            if row["expires"] is not None:
                raise ValueError("Проверьте запись токена API.")
        elif type(row["expires"]) is not int or not row["issued"] < row["expires"] <= row["issued"] + 3650 * 86400:
            raise ValueError("Проверьте запись токена API.")
    return rows


def listing(directory=config.BASE):
    return [dict(name=name, scope=row["scope"], issued=row["issued"], expires=row["expires"],
                 compat=row.get("compat", False), extended=row.get("extended", False))
            for name, row in sorted(records(directory).items())]


def issue(name, scope, days=90, directory=config.BASE, *, compat=False, permanent=False, extended=False):
    _check_name(name)
    if type(extended) is not bool or extended and compat is not True:
        raise ValueError("Для расширенного REST включите совместимые адреса.")
    if (scope not in SCOPES or type(compat) is not bool or type(permanent) is not bool
            or (days is not None if permanent else type(days) is not int or not 1 <= days <= 3650)):
        raise ValueError("Выберите доступ и срок действия от 1 до 3650 дней.")
    with (directory / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        entries = records(directory)
        if name in entries or len(entries) >= MAX_TOKENS:
            raise ValueError("Имя уже занято или достигнут предел 32 токена. Отзовите старый токен.")
        secret = "udrv1_" + secrets.token_urlsafe(32)
        now = int(time.time())
        entries[name] = dict(sha256=hashlib.sha256(secret.encode("ascii")).hexdigest(),
                             scope=scope, issued=now, expires=None if permanent else now + days * 86400)
        if compat:
            entries[name]["compat"]=True
        if extended:
            entries[name]["extended"] = True
        if permanent:
            entries[name]["permanent"]=True
        config.save(directory / FILE, entries)
        return secret


def revoke(name, directory=config.BASE):
    _check_name(name)
    with (directory / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        entries = records(directory)
        if not entries.pop(name, None):
            raise ValueError("Токен не найден.")
        config.save(directory / FILE, entries)


def scope(headers, directory=config.BASE, *, compat=False, extended=False):
    if len(headers) != 1 or not (match := AUTH.fullmatch(headers[0])):
        return None
    digest = hashlib.sha256(match[1].encode("ascii")).hexdigest()
    now = time.time()
    try:
        for row in records(directory).values():
            if (hmac.compare_digest(row["sha256"], digest) and row["issued"] <= now
                    and (row.get("permanent") or now < row["expires"]) and (not compat or row.get("compat"))
                    and (not extended or row.get("extended"))):
                return row["scope"]
    except (OSError, ValueError, RecursionError):
        return None
    return None


def snapshot(directory=config.BASE, runtime=config.RUN):
    """Expose the public metrics plus the binding required for a guarded operation."""
    data = metrics.snapshot(directory, runtime)
    primary = config.read(directory / "config.json", {})
    entries = {"primary": primary, **profiles.read_registry(directory)}
    for slot, row in data["profiles"].items():
        rail = entries.get(slot, {}).get("rail")
        row["rail"] = rail if isinstance(rail, str) and pbr.RAIL.fullmatch(rail) else None
        worker = runtime if slot == "primary" else runtime / ("profile-" + slot)
        path = directory / ("config.json" if slot == "primary" else profiles.REGISTRY)
        try:
            request = priority.current(worker, path.stat().st_mtime_ns, time.monotonic(), entries.get(slot))
        except FileNotFoundError:
            request = None
        row["temporary_priority"] = priority.public(request)
    return data


def operate(origin, action, fields, directory=config.BASE, runtime=config.RUN):
    if action not in ("priority", "restart"):
        raise ValueError("Недоступная операция.")
    profile_control.validate(action, fields)
    ok = False
    try:
        profile_control.request(action, fields, runtime=runtime, timeout=8)
        ok = True
    finally:
        events.record(origin, "profiles." + action, ok, fields["id"], directory)
    return {"accepted": True}
