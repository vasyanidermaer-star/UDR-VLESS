"""Admin-initiated Xray jobs survive the panel and monitor restart."""
from pathlib import Path
import secrets
import subprocess
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vless import config, core, core_release as release, events, storage

JOB = "xray-job.json"
UNIT = "udr-vless-xray-maintenance"
CHOICES = ("latest", "check", "update", "pinned", "rollback")


def validate(fields):
    if (not isinstance(fields, dict) or set(fields) != {"operation", "expected", "version"}
            or fields["operation"] not in CHOICES or not isinstance(fields["expected"], str)
            or not release.SHA.fullmatch(fields["expected"])):
        raise ValueError("Неверная операция Xray.")
    if fields["operation"] == "latest":
        if fields["version"] is not None:
            raise ValueError("Сверка Xray не требует номера версии.")
    else:
        release.number(fields["version"])


def last(base):
    job = core._read(base, JOB)
    if not job:
        return None
    if job.get("running") and not 0 <= time.time() - job.get("started", 0) <= 1200:
        return dict(running=False, ok=False, message="Прервано. Проверьте udr-vless xray status.")
    return job


def status(base):
    job = last(base)
    if job and job.get("running"):
        return dict(job=job)
    return dict(job=job, **core.run("status", base=base))


def launch(fields, base=config.BASE):
    validate(fields)
    action = fields["operation"]
    version = fields["version"]
    with core._lock(base / ".xray-job.lock"):
        previous = last(base) or {}
        if previous.get("running"):
            raise ValueError("Дождитесь завершения операции Xray.")
        view = core.run("status", base=base)
        if view["pending"] or view["current"]["sha256"] != fields["expected"]:
            raise ValueError("Обновите состояние Xray.")
        if action in ("check", "update"):
            if (not previous.get("ok") or previous.get("version") != version
                    or previous.get("expected") != fields["expected"]
                    or previous.get("action") not in ("latest", "check")):
                raise ValueError("Сначала сверьте стабильную версию Xray.")
        if action == "pinned" and version != view["pinned"]:
            raise ValueError("Проверьте версию комплекта.")
        if action == "rollback" and (view["previous"] or {}).get("version") != version:
            raise ValueError("Предыдущая версия недоступна.")
        storage.prepare(base, metadata=action == "latest")
        key = secrets.token_hex(16)
        job = dict(id=key, running=True, started=int(time.time()), action=action, expected=fields["expected"],
                   version=version, message="Операция Xray выполняется.")
        core._set(base, JOB, job)
        try:
            # Nothing supplied by the browser is interpreted as a path or a command.
            subprocess.run(["systemd-run", "--quiet", "--collect", "--unit=" + UNIT, "--property=UMask=0077",
                            "--property=RuntimeMaxSec=1100", "--property=TimeoutStopSec=150",
                            "/usr/bin/python3", "-IB", str(base / "app/vless/core_jobs.py"), key, action,
                            fields["expected"], version or "-"], capture_output=True, timeout=12, check=True)
        except (OSError, subprocess.SubprocessError):
            if (last(base) or {}).get("id") == key:
                core._set(base, JOB, dict(job, running=False, ok=False, message="Служба обновления недоступна."))
            raise ValueError("Служба обновления Xray недоступна.") from None


def worker(key, action, expected, version, base=config.BASE):
    validate(dict(operation=action, expected=expected, version=version))
    job = last(base) or {}
    if (not job.get("running") or job.get("id") != key or job.get("action") != action
            or job.get("version") != version or job.get("expected") != expected):
        return 1
    ok = False
    message = "Ошибка Xray. Проверьте состояние по SSH."
    try:
        options = dict(base=base, expected=expected, via="tunnel")
        if action in ("check", "update"):
            options["version"] = version
        if action in ("rollback", "pinned"):
            options["target"] = version
        result = core.run(action, **options)
        if action == "latest":
            version = result["latest"]["version"]
            message = "Стабильная версия " + version + (" доступна для обновления." if result["newer"] else ".")
        elif action == "check":
            message = "Xray " + version + " проверен со всеми профилями."
        else:
            message = ("Установлен Xray " if result["changed"] else "Сохранён Xray ") + result["current"]["version"] + "."
        ok = True
    except (OSError, RuntimeError, ValueError, TypeError, RecursionError, KeyError, KeyboardInterrupt) as exc:
        if (base / core.PENDING).exists():
            message = "Нужна команда udr-vless xray recover по SSH."
        elif storage.message(exc):
            message = storage.message(exc)
        elif action in ("check", "latest"):
            message = "Проверка не прошла. Проверьте доступность GitHub через основной профиль и настройки каналов."
        else:
            message = "Замена не выполнена. Проверьте версию и каналы через udr-vless selftest --explain."
    finally:
        if (last(base) or {}).get("id") == key:
            core._set(base, JOB, dict(job, running=False, ok=ok, message=message, version=version))
        events.record("panel", "xray." + action, ok, directory=base)
    return 0 if ok else 1


if __name__ == "__main__":
    core.protect()
    sys.exit(worker(sys.argv[1], sys.argv[2], sys.argv[3], None if sys.argv[4] == "-" else sys.argv[4]))
