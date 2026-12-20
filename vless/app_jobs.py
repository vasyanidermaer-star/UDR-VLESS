"""Password-confirmed application updates in a dedicated transient service."""
from pathlib import Path
import secrets
import subprocess
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vless import app_release, app_restore, config, core, events, package, storage, updates

JOB = "app-release-job.json"
UNIT = "udr-vless-app-maintenance"
CHOICES = ("check", "verify", "channel", "apply", "rollback")


def validate(fields):
    if (not isinstance(fields, dict) or set(fields) - {"branch", "commit"} != {"operation", "channel", "expected", "version", "sha256"}
            or fields["operation"] not in CHOICES or fields["channel"] not in updates.CHANNELS
            or not isinstance(fields["expected"], str) or not package.SHA.fullmatch(fields["expected"])):
        raise ValueError("Проверьте параметры обновления приложения.")
    if ("branch" in fields) != (fields["channel"] == "branch"):
        raise ValueError("Проверьте канал обновлений.")
    name = app_release.source(fields["channel"], fields.get("branch"))
    if name and fields["operation"] in ("apply", "verify"):
        if not isinstance(fields.get("commit"), str) or not app_release.COMMIT.fullmatch(fields["commit"]):
            raise ValueError("Проверьте полный идентификатор коммита обновления.")
    elif "commit" in fields:
        raise ValueError("Выберите только канал.")
    if fields["operation"] in ("check", "channel"):
        if fields["version"] is not None or fields["sha256"] is not None:
            raise ValueError("Выберите только канал.")
    else:
        package.number(fields["version"])
        if not isinstance(fields["sha256"], str) or not package.SHA.fullmatch(fields["sha256"]):
            raise ValueError("Нужна контрольная сумма выбранного выпуска.")


def last(base):
    job = core._read(base, JOB)
    if not job:
        return None
    if job.get("running") and not 0 <= time.time() - job.get("started", 0) <= 1650:
        return dict(running=False, ok=False, message="Операция прервана. Проверьте udr-vless drift.")
    return job


def status(base):
    job = last(base)
    if job and job.get("running"):
        return dict(job=job)
    return dict(job=job, **updates.run("status", base=base))


def launch(fields, base=config.BASE):
    validate(fields)
    action = fields["operation"]
    with core._lock(base / ".app-job.lock"):
        previous = last(base) or {}
        if previous.get("running"):
            raise ValueError("Дождитесь завершения обновления.")
        state = updates.run("status", base=base)
        if state["installed"] != fields["expected"]:
            raise ValueError("Установка изменилась. Обновите страницу.")
        target = {key: fields[key] for key in ("version", "sha256")}
        if action == "rollback" and target != state["previous"]:
            raise ValueError("Резервная копия изменилась.")
        if action in ("apply", "verify"):
            allowed = ("verify",) if action == "apply" else ("check", "verify")
            if (previous.get("operation") not in allowed or not previous.get("ok") or not previous.get("ready")
                    or fields.get("branch") != previous.get("branch")
                    or "commit" in fields and fields["commit"] != previous.get("commit")
                    or any(fields[k] != previous.get(k) for k in ("channel", "expected", "version", "sha256"))):
                raise ValueError("Сверьте выпуск и проверьте его перед установкой.")
        storage.prepare(base, metadata=action in ("check", "channel"))
        key = secrets.token_hex(16)
        job = dict(fields, id=key, running=True, started=int(time.time()), message="Операция выполняется.")
        if action in ("apply", "verify"):
            reviewed = previous.get("commit")
            if not isinstance(reviewed, str) or not app_release.COMMIT.fullmatch(reviewed):
                raise ValueError("Проверьте полный идентификатор коммита обновления.")
            job["reviewed_commit"] = reviewed
            if previous.get("ref"):
                job["reviewed_ref"] = previous["ref"]
            if action == "verify" and previous.get("notes"):
                job["notes"] = previous["notes"]
        core._set(base, JOB, job)
        context = [fields.get("branch", "-"), fields.get("commit", "-")] if "branch" in fields or "commit" in fields else []
        try:
            subprocess.run(["systemd-run", "--quiet", "--collect", "--unit=" + UNIT, "--property=UMask=0077",
                            "--property=RuntimeMaxSec=1500", "--property=TimeoutStopSec=180",
                            "/usr/bin/python3", "-IB", str(base / "app/vless/app_jobs.py"), key, action,
                            fields["channel"], fields["expected"], fields["version"] or "-", fields["sha256"] or "-", *context],
                           timeout=12, capture_output=True, check=True)
        except (OSError, subprocess.SubprocessError):
            if (last(base) or {}).get("id") == key:
                core._set(base, JOB, dict(job, running=False, ok=False, message="Служба обновления недоступна."))
            raise ValueError("Служба обновления приложения недоступна.") from None


def worker(key, action, channel, expected, version, checksum, *context, base=config.BASE):
    fields = dict(operation=action, channel=channel, expected=expected,
                  version=None if version == "-" else version, sha256=None if checksum == "-" else checksum)
    if len(context) not in (0, 2):
        return 1
    extra = {k:v for k, v in zip(("branch", "commit"), context) if v != "-"}
    fields.update(extra)
    validate(fields)
    job = last(base) or {}
    if not job.get("running") or job.get("id") != key or any(job.get(k) != v for k, v in fields.items()):
        return 1
    if action in ("apply", "verify"):
        reviewed = job.get("reviewed_commit")
        if not isinstance(reviewed, str) or not app_release.COMMIT.fullmatch(reviewed):
            return 1
        extra["commit"] = reviewed
        extra["expected_ref"] = job.get("reviewed_ref")
    ok = False
    message = "Ошибка обновления. Проверьте udr-vless drift по SSH."
    try:
        # Keep all needed code in memory before replacing the running application.
        result = updates.run(action, selected=channel, version=fields["version"], expected=expected,
                             sha256=fields["sha256"], via="tunnel", base=base, **extra)
        if action in ("check", "verify"):
            info = result["release"]
            ready = info["newer"] and info["ci"] == "success"
            job.update(ready=ready, **{k: info[k] for k in ("version", "sha256", "commit", "ci")})
            if info.get("ref"):
                job["ref"] = info["ref"]
            if info.get("notes"):
                job["notes"] = info["notes"]
            if not info["newer"]:
                message = "Более новой версии нет."
            elif not ready:
                message = "Ещё нет успешной проверки GitHub Actions для этого выпуска."
            elif action == "verify":
                message = "Комплект и настройки проверены. Можно установить обновление."
            else:
                message = "Доступно обновление. Проверьте комплект и настройки."
        elif action == "channel":
            message = "Канал обновлений сохранён."
        else:
            message = "Установлена версия " + result["version"] + "."
        ok = True
    except (OSError, ValueError, RuntimeError, TypeError, RecursionError, KeyError, KeyboardInterrupt) as exc:
        if isinstance(exc, app_restore.IncompatibleRelease):
            # Other failures may contain a private path, URL or configuration.
            message = str(exc)
        elif storage.message(exc):
            message = storage.message(exc)
        elif action in ("check", "verify"):
            message = "Проверка не прошла. Проверьте доступность GitHub через VLESS и настройки профилей."
    finally:
        if (last(base) or {}).get("id") == key:
            core._set(base, JOB, dict(job, running=False, ok=ok, message=message))
        events.record("panel", "update." + action, ok, directory=base)
    return 0 if ok else 1


if __name__ == "__main__":
    core.protect()
    sys.exit(worker(*sys.argv[1:]))
