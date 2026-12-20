"""Narrow, admin-only control for encrypted scheduled backups."""
from pathlib import Path
import re
import tempfile
import time

from . import archives, backup_remote, backup_schedule as schedule, backup_telegram, bot, config

INVALID = "Проверьте параметры расписания и подтверждение операции."
PUBLIC = "Загрузите один открытый сертификат PEM без закрытого ключа."
PEM = re.compile(r"-----BEGIN CERTIFICATE-----\r?\n(?:[a-zA-Z0-9+/=]+\r?\n)+-----END CERTIFICATE-----(?:\r?\n)?")
ACTIONS = ("set", "set-password", "retime", "off", "check", "run", "telegram-on", "telegram-off", *archives.ACTIONS)
READ = ("check", *archives.READ)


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
    if action not in READ:
        keys.add("confirm")
        if fields.get("confirm") is not True:
            raise ValueError(INVALID)
    if action in ("once", "set"):
        keys.update(("recipient", "fingerprint"))
    if action in ("set", "set-password", "retime"):
        keys.update(("hours", "keep"))
    if action == "catalog":
        keys.add("page")
        config.integer(fields.get("page"), 0, 100000, "Страница")
    if action in ("once-password", "inspect-password", "set-password"):
        from . import backup_password
        keys.add("passphrase")
        backup_password.validate(fields.get("passphrase"))
    if action in ("download", "delete-file", "verify-file", "inspect-password"):
        keys.add("id")
        if not isinstance(fields.get("id"), str) or not archives.HASH.fullmatch(fields["id"]):
            raise ValueError(INVALID)
    if action.startswith("sftp-"):
        keys.add("target")
        if not isinstance(fields.get("target"), str) or not re.fullmatch(r"off|[0-9a-f]{64}", fields["target"]):
            raise ValueError(INVALID)
        if action == "sftp-set":
            target = {k:fields.get(k) for k in ("ip","port","user","directory","fingerprint")}
            keys.update(target)
            backup_remote._target(dict(target, record=""))
        if action == "sftp-rotation":
            keys.add("keep")
            config.integer(fields.get("keep"), 0, 90, "Количество копий")
    if action == "telegram-on":
        keys.add("chat")
        if not isinstance(fields.get("chat"), str) or not bot.CHAT.fullmatch(fields["chat"]):
            raise ValueError(backup_telegram.DENIED)
        if "admins" in fields:
            keys.add("admins")
            backup_telegram.admin_ids(fields["admins"])
    if set(fields) != keys:
        raise ValueError(INVALID)
    if action in ("set", "set-password", "retime"):
        if type(fields["hours"]) is not int or type(fields["keep"]) is not int:
            raise ValueError(INVALID)
        config.integer(fields["hours"], 1, 720, "Интервал, ч")
        config.integer(fields["keep"], 1, 90, "Количество копий")
    if action in ("set", "once"):
        pem = fields["recipient"]
        if not isinstance(pem, str) or len(pem) > schedule.CERT_LIMIT or not PEM.fullmatch(pem):
            raise ValueError(PUBLIC)
        if schedule._fingerprint(pem.replace("\r\n", "\n")) != fields["fingerprint"]:
            raise ValueError(PUBLIC)


def status(base, runtime):
    from . import backup_password
    local = schedule.status(base=base, runtime=runtime)
    remote = backup_remote.status(base=base, runtime=runtime)
    view = {"enabled": local["enabled"], "revision": local.get("revision", "off"),
            "remote": {k: remote[k] for k in ("enabled", "pending", "delivered", "rotation") if k in remote}}
    view["remote"]["failed"] = bool(remote.get("last_error"))
    view["telegram"] = backup_telegram.status(base)
    view["udrbak_support"] = backup_password.capabilities()
    view["can_schedule_udrbak"] = view["udrbak_support"]["scheduled"]
    if local["enabled"]:
        view["format"] = "udrbak" if local.get("password_format") else "cms"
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
    if action in archives.ACTIONS:
        return archives.apply(fields, base, runtime)
    result = None
    if action == "set":
        with tempfile.TemporaryDirectory(prefix="udr-backup-public-") as work:
            path = Path(work) / "certificate.pem"
            path.write_text(fields["recipient"], encoding="ascii")
            schedule.configure(path, fields["hours"], fields["keep"], base=base, runtime=runtime,
                               expected=fields["expected"], fingerprint=fields["fingerprint"])
    elif action == "set-password":
        schedule.configure_password(fields["passphrase"], fields["hours"], fields["keep"],
                                    base=base, runtime=runtime, expected=fields["expected"])
    elif action == "retime":
        schedule.retime(fields["hours"], fields["keep"], base=base, runtime=runtime, expected=fields["expected"])
    elif action == "run":
        schedule.run_now(base=base, runtime=runtime, expected=fields["expected"])
    elif action == "telegram-on":
        backup_telegram.enable(fields["chat"], fields["confirm"], base=base, expected=fields["expected"],
                               admins=fields.get("admins", ""))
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
