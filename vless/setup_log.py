"""Setup events contain only allowlisted states, never exception or command text."""
import errno
import os
from contextlib import contextmanager
from contextvars import ContextVar

from . import events, pbr


ERRORS = {
    "RAIL_NOT_FOUND": "Не найден WireGuard VPN Client.",
    "RAIL_NOT_DEDICATED": "Профиль не является выделенным Rail.",
    "RAIL_ALREADY_USED": "Профиль, таблица или метка уже заняты.",
    "RAIL_AMBIGUOUS": "Нужен явный выбор выделенного профиля.",
    "RAIL_UNVERIFIED": "Недостаточно данных для безопасного выбора.",
    "RAIL_CONFIG_MISMATCH": "Параметры профиля не совпадают с rail.conf.",
    "RAIL_CHANGED": "Профиль изменился после проверки.",
    "RAIL_CONFIG_INVALID": "Проверьте содержимое, владельца и права rail.conf.",
    "RAIL_FILE_FAILED": "Не удалось подготовить rail.conf.",
    "PBR_NOT_FOUND": "Не найдено правило маршрутизации UniFi.",
    "PBR_INVALID": "Правило маршрутизации некорректно или неоднозначно.",
    "WAN_NOT_FOUND": "Не удалось определить интерфейс WAN.",
    "UNIFI_PENDING": "Настройки UniFi ещё не готовы.",
    "WEB_PORT_BUSY": "Порт веб-панели занят.",
    "WEB_BIND_INVALID": "Не удалось открыть панель на указанном адресе и порту LAN.",
    "PASSWORD_INVALID": "Пароль администратора не соответствует требованиям.",
    "PASSWORD_MISMATCH": "Пароли администратора не совпадают.",
    "TLS_FAILED": "Не удалось подготовить или проверить сертификат панели.",
    "SERVICE_START_FAILED": "Не удалось зарегистрировать или запустить службы.",
    "USER_CANCELLED": "Пользователь отменил установку.",
    "INPUT_EOF": "Ввод завершён до окончания установки.",
    "INPUT_REQUIRED": "Для выбора профиля нужен терминал или параметр --rail.",
    "UNEXPECTED_ERROR": "Не удалось завершить этап установки.",
}
STAGES = {
    "validation": "Параметры установки проверены.",
    "resume": "Обнаружена незавершённая установка.",
    "rail_file": "Файл rail.conf подготовлен.",
    "rail_selection": "Профиль маршрутизации проверен.",
    "web_bind": "Адрес и порт проверены.",
    "web_password": "Пароль проверен.",
    "web_tls": "Сертификат проверен.",
    "configuration": "Параметры маршрутизации подготовлены.",
    "channels": "Настройки каналов подготовлены.",
    "web_publish": "Параметры веб-панели сохранены.",
    "services": "Службы зарегистрированы и запущены.",
    "complete": "Установка завершена.",
}
_CURRENT = ContextVar("udr_setup_log", default=None)


class Problem(ValueError):
    def __init__(self, code, hint=""):
        self.code = code
        super().__init__((ERRORS[code] + " " + hint).strip())


def _fields(stage, rail, code):
    return dict(stage=stage, rail=rail, error_code=code,
                message=ERRORS[code] if code else STAGES[stage],
                retryable=bool(code and code not in ("USER_CANCELLED", "INPUT_EOF")))


def valid(item, fields):
    stage, rail, code = (item.get(name) for name in ("stage", "rail", "error_code"))
    if (not isinstance(stage, str) or stage not in STAGES
            or (rail is not None and not (isinstance(rail, str) and pbr.RAIL.fullmatch(rail)))
            or (code is not None and not (isinstance(code, str) and code in ERRORS))
            or item["ok"] is not (code is None) or type(item.get("retryable")) is not bool):
        return False
    expected = _fields(stage, rail, code)
    return item.keys() == fields | expected.keys() and all(item[k] == v for k, v in expected.items())


def write(base, stage, rail=None, code=None):
    name = rail if isinstance(rail, str) and pbr.RAIL.fullmatch(rail) else None
    events.record("cli", "setup", code is None, directory=base, setup=_fields(stage, name, code))


def stage(name, rail=None):
    context = _CURRENT.get()
    if context is not None:
        context["stage"] = name
        if name == "rail_selection":
            context["rail"] = rail


def report(code=None):
    context = _CURRENT.get()
    if context is not None:
        key = (context["stage"], context["rail"], code)
        if key != context["previous"]:
            write(context["base"], *key)
            context["previous"] = key


def _failure(stage, exc):
    if isinstance(exc, Problem):
        return exc.code
    if isinstance(exc, (KeyboardInterrupt, SystemExit)):
        return "USER_CANCELLED"
    if isinstance(exc, EOFError):
        return "INPUT_EOF"
    if stage == "web_bind" and getattr(exc, "errno", None) == errno.EADDRINUSE:
        return "WEB_PORT_BUSY"
    if stage == "web_password" and isinstance(exc, ValueError):
        return "PASSWORD_INVALID"
    return {"web_bind": "WEB_BIND_INVALID", "web_tls": "TLS_FAILED",
            "rail_file": "RAIL_FILE_FAILED"}.get(stage, "UNEXPECTED_ERROR")


@contextmanager
def session(base, args):
    # Standalone read-only checks must not create either a journal or its lock.
    preflight = getattr(args, "validate_only", False)
    if getattr(args, "dry_run", False) or (preflight and os.getenv("UDR_SETUP_PHASE") != "validate"):
        yield
        return
    context = dict(base=base, stage="validation", rail=args.rail, previous=None)
    token = _CURRENT.set(context)
    try:
        yield
    except BaseException as exc:
        write(base, context["stage"], context["rail"], _failure(context["stage"], exc))
        raise
    else:
        if not preflight:
            write(base, "configuration", args.rail)
    finally:
        _CURRENT.reset(token)
