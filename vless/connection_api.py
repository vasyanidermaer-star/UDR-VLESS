"""Admin boundary for inactive imports and two-step network changes."""

import hashlib
import hmac
import json
import os
import secrets
import sys
import time
from pathlib import Path

from . import adapters, config
from . import connection_import as reader
from . import connections as db

_KEY = secrets.token_bytes(32)
SAFE = {
    db.BAD,
    db.STALE,
    db.CONFLICT,
    db.NO_LAN,
    db.DUP_KEY,
    db.TRIAL,
    "Для этого канала уже выбран выход группы. Сначала отключите привязку TUN в «Подключениях».",
    "Ключ WireGuard или AmneziaWG уже используется другим туннелем или группой.",
    reader.BAD_ZIP,
    reader.BAD_FORMAT,
    reader.NO_PROFILES,
    reader.BAD_YAML,
    db.engine.MISSING,
    db.engine.ERROR,
    db.connection_policy.BAD,
    db.connection_policy.CLASH,
    db.connection_policy.V6,
    "Для самоподписанного сертификата Hysteria 2 нужен pinSHA256.",
    "Неверный отпечаток сертификата Hysteria 2.",
    "Добавьте сертификат CA к импорту.",
    "Команды PreUp/PostUp/PreDown/PostDown в профиле запрещены.",
    "Для TUN нужен один действующий канал PBR без аварийного WAN и общих каналов.",
    "Автовыбор не включает Direct и конфликтующие учётные записи.",
    "Для резерва Nexus нужны успешная ручная проверка и отдельное разрешение.",
    "Проверьте запуск выбранного транспорта.",
    "Проверка TUN пока не пройдена.",
    "Выход не поддерживает UDP.",
    "Проверьте интерфейс WAN.",
    "Проверьте таблицу и метку выбранного профиля UniFi PBR.",
    "Дождитесь проверки контроллером.",
    "Назначьте порт, TUN или интервал проверки.",
    "Нет сохранённого состояния для возврата.",
    "Повторите проверку через 10 секунд.",
    "Изменений нет.",
    "Сначала включите группу.",
}


def _sign(owner, params, timestamp):
    blob = json.dumps([owner, params, timestamp], sort_keys=True, allow_nan=False).encode()
    return hmac.new(_KEY, blob, hashlib.sha256).hexdigest()


def request(action, fields, base, owner, reauth, runtime=config.RUN):
    """Only invoked after role, listener, Origin and CSRF validation."""
    try:
        db.require(isinstance(fields, dict))
        if action == "status" and not fields:
            return 200, db.view(base, runtime)
        if action == "preview" and set(fields) == {"files"}:
            return 200, db.preview(base, db.inputs(fields["files"]), owner)
        if action in ("apply", "cancel") and set(fields) == {"token"}:
            return 200, db.finish(base, owner, fields["token"], action == "apply")
        if action == "check" and set(fields) == {"group", "rev", "full"}:
            return 200, db.check_request(base, runtime, fields["group"], fields["rev"], fields["full"])
        if action in ("confirm", "revert") and set(fields) == {"id"}:
            return 200, db.confirm(base, runtime, fields["id"], action == "confirm")
        if action in ("plan", "change"):
            plan = {k: fields[k] for k in ("group", "updates", "rev", "undo")}
            db.require(type(plan["undo"]) is bool and isinstance(plan["updates"], dict))
            args = (base, plan["group"], plan["updates"], plan["rev"])
            if action == "plan" and fields == plan:
                result = db.trial(*args, undo=plan["undo"])
                stamp = int(time.monotonic())
                return 200, dict(result, stamp=stamp, review=_sign(owner, plan, stamp))
            if action == "change" and set(fields) == set(plan) | {"stamp", "review", "password", "ack"}:
                stamp = fields["stamp"]
                db.require(
                    config.request_current(stamp, time.monotonic(), 180)
                    and isinstance(fields["review"], str)
                    and hmac.compare_digest(fields["review"], _sign(owner, plan, stamp)),
                    db.STALE,
                )
                if not isinstance(fields["password"], str) or not reauth(fields["password"]):
                    return 403, {"error": "Подтвердите пароль администратора."}
                return 200, db.trial(*args, execute=True, ack=fields["ack"], undo=plan["undo"])
        raise ValueError(db.BAD)
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError) as exc:
        error = str(exc) if isinstance(exc, ValueError) and str(exc) in SAFE else db.BAD
        return (409 if error in (db.STALE, db.TRIAL, db.CONFLICT) else 400), {"error": error}
    except (OSError, RuntimeError):
        return 503, {"error": "Модуль подключений временно недоступен."}


def parser(sub):
    name = sub.add_parser("connections", help="Импорт и проверка подключений", allow_abbrev=False)
    actions = name.add_subparsers(dest="action", required=True)
    for operation in ("list", "cancel", "accept", "engines"):
        actions.add_parser(operation, allow_abbrev=False)
    for operation in ("nexus-status", "nexus-rollback"):
        actions.add_parser(operation, allow_abbrev=False)
    module = actions.add_parser("nexus-install", allow_abbrev=False)
    module.add_argument("folder", type=Path)
    module.add_argument("--publisher-sha256", required=True)
    preview = actions.add_parser("preview", allow_abbrev=False)
    preview.add_argument("paths", type=Path, nargs="*")
    preview.add_argument("--stdin-zip", action="store_true")
    preview.add_argument("--summary", action="store_true")
    export = actions.add_parser("export", allow_abbrev=False)
    export.add_argument("id")
    export.add_argument("path", type=Path)
    export.add_argument("--local", type=int, help="Сохранённые локальные параметры Hysteria 2, начиная с 1")


def cli(args, base=config.BASE, runtime=config.RUN):
    if args.action == "list":
        export = db.view(base, runtime)
        result = {k: export[k] for k in ("groups", "items", "trial", "controller", "status")}
    elif args.action == "engines":
        result = db.engine.capabilities(base)
    elif args.action in ("nexus-status", "nexus-install", "nexus-rollback"):
        from . import nexus, nexus_module

        arch = nexus.architecture()
        if args.action == "nexus-install":
            result = nexus_module.install(base, args.folder, arch, args.publisher_sha256)
        elif args.action == "nexus-rollback":
            result = nexus_module.rollback(base, arch)
        else:
            result = nexus_module.summary(base, arch)
        result["available"] = db.engine.ready(base, "nexus")
    elif args.action == "preview":
        db.require(bool(args.paths) != args.stdin_zip)
        files = (
            [("input.zip", sys.stdin.buffer.read(reader.MAX_TOTAL + 1))]
            if args.stdin_zip
            else reader.files_from_folder(args.paths)
        )
        data = db.preview(base, files, "cli")
        result = {k: data[k] for k in (("summary", "added") if args.summary else ("summary", "added", "items"))}
    elif args.action in ("accept", "cancel"):
        draft = config.read_settings(base / db.DRAFT, limit=db.MAX_DB, error=db.STALE, default=None)
        db.require(draft, db.STALE)
        result = db.finish(base, "cli", draft["info"]["token"], args.action == "accept")
    elif args.action == "export":
        item = db.records(db.get(base)).get(args.id)
        db.require(item and not args.path.is_symlink())
        raw = adapters.export(item, args.local).encode("utf-8")
        with os.fdopen(
            os.open(args.path, os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL, 0o600), "wb"
        ) as stream:
            stream.write(raw)
        result = {"exported": True}
    else:
        raise ValueError(db.BAD)
    print(json.dumps(result, ensure_ascii=False, indent=2))
