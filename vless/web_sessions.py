"""Persist only authenticated browser sessions, in RAM for the current boot."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat

from . import config

LIVE_BASE = config.BASE
SETTINGS = "web-session-policy.json"
RUNTIME = Path("/run/udr-vless-web")
DEFAULT = dict(idle_minutes=15, lifetime_minutes=30, revision="")
RATES = dict(requests_per_minute=1200, posts_per_minute=240)
STANDARD_MAX = 24 * 60
MAX_MINUTES = 720 * 60
FIELDS = ("user", "role", "ip", "id", "started", "created", "touched", "factor_failures")


def public(settings):
    return {name: settings[name] for name in ("idle_minutes", "lifetime_minutes")}


def limits(settings):
    return {key: settings.get(key, default) for key, default in RATES.items()}


def validate(settings):
    if (not isinstance(settings, dict) or not set(DEFAULT) <= set(settings)
            or set(settings) - set(DEFAULT) - set(RATES) - {"extended"}
            or not isinstance(settings["revision"], str)
            or not re.fullmatch(r"(?:[a-f0-9]{32})?", settings["revision"])
            or any(type(n) is not int for n in public(settings).values())
            or not 1 <= settings["idle_minutes"] <= settings["lifetime_minutes"] <= MAX_MINUTES):
        raise ValueError("Укажите от 1 до 43200 минут. Простой не может превышать срок сеанса.")
    if settings.get("extended", False) is not (settings["lifetime_minutes"] > STANDARD_MAX):
        raise ValueError("Для сеансов дольше суток требуется отдельное подтверждение.")
    if set(settings) & set(RATES):
        total, posts = settings.get("requests_per_minute"), settings.get("posts_per_minute")
        if (type(total) is not int or type(posts) is not int
                or not 60 <= total <= 6000 or not 10 <= posts <= min(total, 1200)):
            raise ValueError("Задайте от 60 до 6000 запросов и от 10 до 1200 POST в минуту в пределах общего лимита.")
    return settings


def policy(directory=config.BASE):
    return validate(config.read(directory / SETTINGS, DEFAULT.copy()))


def change(directory, values=None):
    previous = policy(directory)
    if values is None:
        values = {k: v for k, v in previous.items() if k != "revision"}
    if (not isinstance(values, dict) or not set(public(DEFAULT)) <= set(values)
            or "revision" in values):
        raise ValueError("Укажите оба ограничения времени.")
    # Older clients only update the two session timeouts, never reset existing request limits.
    if not set(values) & set(RATES):
        values = dict(values, **limits(previous))
    result = validate(dict(values, revision=secrets.token_hex(16)))
    if limits(result) == RATES:
        for key in RATES:
            result.pop(key)
    if result.get("extended") is False:
        result.pop("extended")
    config.save(directory / SETTINGS, result)
    return public(result)


def key(token):
    if not isinstance(token, str) or not re.fullmatch("[0-9a-f]{64}", token):
        return ""
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def csrf(token):
    return hmac.digest(token.encode("ascii"), b"UDR-VLESS panel CSRF v1", "sha256").hex()


def expired(row, settings, now):
    return not (row["created"] <= row["touched"] <= now
                and now < row["created"] + 60 * settings["lifetime_minutes"]
                and now < row["touched"] + 60 * settings["idle_minutes"])


def path(directory):
    root = RUNTIME if directory == LIVE_BASE else directory / ".web-runtime"
    return root / "sessions.json"


def invalidate(directory):
    path(directory).unlink(missing_ok=True)


def boot_id():
    return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()


def _message(data):
    return json.dumps(data, ensure_ascii=True, separators=(",", ":"), sort_keys=True, allow_nan=False).encode()


class Store:
    def __init__(self, directory, origin):
        self.file = path(directory)
        self.file.parent.mkdir(mode=0o700, exist_ok=True)
        self._private(self.file.parent, 0o700, stat.S_ISDIR)
        self.context = ["udr-vless.session.v1", boot_id(), origin]

    @staticmethod
    def _private(item, mode, check):
        st = item.lstat()
        if not check(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != mode:
            raise ValueError("Проверьте права на каталог и файл сеансов панели.")

    def _tag(self, digest, row, users, settings):
        # Bind each record to this boot, host, TLS certificate, account and policy.
        # Neither the cookie, the CSRF token nor password or OTP material goes to disk.
        credentials = users[row["user"]]
        context = [self.context, settings, credentials, digest, row]
        return hmac.digest(bytes.fromhex(users["admin"]["record"]), _message(context), "sha256").hex()

    def load(self, users, settings, now):
        result = {}
        try:
            self._private(self.file, 0o600, stat.S_ISREG)
            if self.file.stat().st_size > 65536:
                return {}
            cache = config.read(self.file)
            if not isinstance(cache, list) or len(cache) > 32:
                return {}
            for digest, row, tag in cache:
                if (isinstance(row, dict) and set(row) == set(FIELDS) and row["user"] in users
                        and isinstance(digest, str) and re.fullmatch("[0-9a-f]{64}", digest)
                        and isinstance(tag, str) and hmac.compare_digest(self._tag(digest, row, users, settings), tag)
                        and users[row["user"]]["role"] == row["role"] and not expired(row, settings, now)):
                    result[digest] = row
        except (OSError, KeyError, TypeError, ValueError, RecursionError, OverflowError):
            return {}
        return result

    def save(self, sessions, users, settings):
        entries = []
        for digest, session in sessions.items():
            row = {name: session[name] for name in FIELDS}
            entries.append([digest, row, self._tag(digest, row, users, settings)])
        try:
            if entries:
                config.save(self.file, entries)
            else:
                self.file.unlink(missing_ok=True)
        except OSError:
            # Never keep a snapshot with an older set of revoked sessions.
            self.file.unlink(missing_ok=True)
            raise
