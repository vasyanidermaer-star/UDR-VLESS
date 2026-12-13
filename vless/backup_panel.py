"""Narrow, admin-only control for encrypted scheduled backups."""
from pathlib import Path
import re
import tempfile
import time

from . import backup_remote, backup_schedule as schedule, backup_telegram, bot, config

INVALID = "Проверьте параметры расписания и подтверждение операции."
PUBLIC = "Загрузите один открытый сертификат PEM без закрытого ключа."
PEM = re.compile(r"-----BEGIN CERTIFICATE-----\r?\n(?:[a-zA-Z0-9+/=]+\r?\n)+-----END CERTIFICATE-----(?:\r?\n)?")
ACTIONS = ("set", "off", "check", "run", "telegram-on", "telegram-off")


def validate(fields):
    if not isinstance(fields, dict):
        raise ValueError(INVALID)
    action = fields.get("action")
    if fields == {"action": "status"}:
        return
    if action not in ACTIONS or not isinstance(fields.get("expected"), str) or not re.fullmatch(
            r"off|[0-9a-f]{64}", fields["expected"]):
        raise ValueError(INVALID)
    keys = {"action", "expected"}
    if action != "check":
        keys.add("confirm")
        if fields.get("confirm") is not True:
            raise ValueError(INVALID)
    if action == "set":
        keys.update(("hours", "keep", "recipient", "fingerprint"))
    if action == "telegram-on":
        keys.add("chat")
        if not isinstance(fields.get("chat"), str) or not bot.CHAT.fullmatch(fields["chat"]):
            raise ValueError(backup_telegram.DENIED)
    if set(fields) != keys:
        raise ValueError(INVALID)
    if action == "set":
        if type(fields["hours"]) is not int or type(fields["keep"]) is not int:
            raise ValueError(INVALID)
        config.integer(fields["hours"], 1, 720, "Интервал, ч")
        config.integer(fields["keep"], 1, 90, "Количество копий")
        pem = fields["recipient"]
        if not isinstance(pem, str) or len(pem) > schedule.CERT_LIMIT or not PEM.fullmatch(pem):
            raise ValueError(PUBLIC)
        if schedule._fingerprint(pem.replace("\r\n", "\n")) != fields["fingerprint"]:
            raise ValueError(PUBLIC)


def status(base, runtime):
    local = schedule.status(base=base, runtime=runtime)
    remote = backup_remote.status(base=base, runtime=runtime)
    view = {"enabled": local["enabled"], "revision": local.get("revision", "off"),
            "remote": {k: remote[k] for k in ("enabled", "pending", "delivered", "rotation") if k in remote}}
    view["remote"]["failed"] = bool(remote.get("last_error"))
    view["telegram"] = backup_telegram.status(base)
    if local["enabled"]:
        view.update({key: local[key] for key in ("hours", "keep", "recipient_sha256", "copies", "latest",
                                                 "next_due", "verified_at_creation")})
        view["failed"] = bool(local["last_error"])
        view["overdue"] = bool(local["latest"] and time.time() > local["next_due"] + 2 * schedule.INTERVAL)
    return view


def health(base, runtime):
    if not any((base / name).is_file() for name in (schedule.SCHEDULE, backup_remote.PLAN)):
        return None
    try:
        view = status(base, runtime)
        return {"enabled": view["enabled"], "copies": view.get("copies", 0), "latest": view.get("latest"),
                "verified_at_creation": view.get("verified_at_creation", False),
                "local_error": bool(view.get("failed") or view.get("overdue")),
                "telegram_error": bool(view["telegram"].get("failed") or view["telegram"].get("paused")),
                "telegram_pending": view["telegram"].get("pending", 0),
                "remote_error": view["remote"]["failed"], "pending": view["remote"].get("pending", 0)}
    except (OSError, ValueError, RuntimeError, TypeError, KeyError):
        return {"invalid": True}


def apply(fields, base, runtime):
    validate(fields)
    action = fields["action"]
    result = None
    if action == "set":
        with tempfile.TemporaryDirectory(prefix="udr-backup-public-") as work:
            path = Path(work) / "certificate.pem"
            path.write_text(fields["recipient"], encoding="ascii")
            schedule.configure(path, fields["hours"], fields["keep"], base=base, runtime=runtime,
                               expected=fields["expected"], fingerprint=fields["fingerprint"])
    elif action == "run":
        schedule.run_now(base=base, runtime=runtime, expected=fields["expected"])
    elif action == "telegram-on":
        backup_telegram.enable(fields["chat"], fields["confirm"], base=base, expected=fields["expected"])
    elif action == "telegram-off":
        backup_telegram.disable(base=base, expected=fields["expected"])
    elif action == "off":
        schedule.disable(base=base, runtime=runtime, expected=fields["expected"])
    elif action == "check":
        result = schedule.verify(base=base, runtime=runtime, expected=fields["expected"])
    view = status(base, runtime)
    if result:
        view["check"] = result
    return view
