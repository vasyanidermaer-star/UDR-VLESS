"""Send newly granted CMS archives to one private Telegram owner over VLESS."""
import fcntl
import hashlib
import json
import re
import time

from . import (backup, backup_check, backup_remote, backup_schedule as schedule, backup_targets as targets,
               bot, config, delivery, events, notify, upgrade)

STATE = ".telegram-delivery.json"
DENIED = "Подтвердите ID владельца из настроек личного чата Telegram и проверьте расписание."
PAUSED = "Получатель или сертификат изменился. Повторно разрешите отправку копий."
INVALID = "Повреждена очередь копий Telegram. Отключите отправку и разрешите её заново."
FAILED = "Telegram не подтвердил доставку зашифрованной копии."
INTERVAL = 60


def _recipient(base):
    cfg = notify.settings(base).get("telegram")
    if not cfg or not bot.CHAT.fullmatch(cfg["chat"]):
        return None
    return cfg


def _binding(cfg):
    value = "\n".join(cfg[k] for k in ("tag", "chat", "token"))
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def _current(base, directory):
    auth = targets.grant(directory, targets.CHAT)
    if not auth:
        return None, None
    plan, cfg = schedule.settings(base), _recipient(base)
    if (not plan or plan["fingerprint"] != auth["certificate"]
            or not cfg or auth["owner"] != _binding(cfg)):
        return auth, None
    return auth, cfg


def enable(chat, confirm, *, base=config.BASE, expected=None):
    if not isinstance(chat, str) or not bot.CHAT.fullmatch(chat) or confirm is not True:
        raise ValueError(DENIED)
    with backup._lock(base / "install.lock", fcntl.LOCK_SH), schedule._schedule_lock(base):
        schedule._unchanged(base, expected)
        plan, cfg = schedule.settings(base), _recipient(base)
        if not plan or not cfg or cfg["chat"] != chat:
            raise ValueError(DENIED)
        directory = schedule._directory(base, create=True)
        if not _current(base, directory)[1]:
            targets.allow(directory, targets.CHAT, _binding(cfg), plan["fingerprint"])


def disable(*, base=config.BASE, expected=None):
    with backup._lock(base / "install.lock", fcntl.LOCK_SH), schedule._schedule_lock(base):
        schedule._unchanged(base, expected)
        targets.revoke(schedule._directory(base), targets.CHAT)


def _state(directory, auth):
    empty = dict(grant=auth["id"], sent=[], count=0, last=0, tries=0, due=0, failure="")
    try:
        row = json.loads(backup_check._read(directory / STATE, 16384))
    except FileNotFoundError:
        return empty
    except (OSError, ValueError, RecursionError):
        raise ValueError(INVALID) from None
    if not isinstance(row, dict):
        raise ValueError(INVALID)
    if row.get("grant") != auth["id"]:
        return empty
    if (set(row) != set(empty) or not isinstance(row["sent"], list) or len(row["sent"]) > 91
            or not all(isinstance(n, str) and backup_remote.ARCHIVE.fullmatch(n) for n in row["sent"])
            or any(type(row[k]) is not int or not 0 <= row[k] < 2**40 for k in ("count", "last", "tries", "due"))
            or not isinstance(row["failure"], str) or not re.fullmatch(r"[a-z0-9_]{0,32}", row["failure"])):
        raise ValueError(INVALID)
    return row


def _queue(directory, auth):
    state = _state(directory, auth)
    files = [p for _, p in schedule._archives(directory, auth["certificate"])]
    names = {path.name for path in files}
    state["sent"] = [name for name in state["sent"] if name in names]
    pending = []
    for path in reversed(files):
        if path.name not in state["sent"]:
            digest = targets.selected(path, targets.CHAT, auth)
            if digest:
                pending.append((path, digest))
    return state, pending


def pending_names(base, directory):
    auth, cfg = _current(base, directory)
    if not cfg:
        return set()
    return {path.name for path, _ in _queue(directory, auth)[1]}


def status(base=config.BASE):
    directory = schedule._directory(base)
    auth, cfg = _current(base, directory)
    if not cfg:
        return {"enabled": False, "paused": bool(auth), "ready": bool(_recipient(base) and schedule.settings(base))}
    state, pending = _queue(directory, auth)
    return dict(enabled=True, paused=False, ready=True, sent=state["count"], pending=len(pending),
                latest=state["last"] or None, retry=state["due"] or None, failed=bool(state["failure"]),
                failure=state["failure"])


def sync(*, base=config.BASE, runtime=config.RUN, background=False):
    # The same lock guards schedule changes, archive rotation, explicit
    # revocation and Telegram credential replacement during a delivery.
    with backup._lock(base / "install.lock", fcntl.LOCK_SH), schedule._schedule_lock(base):
        directory = schedule._directory(base)
        auth, cfg = _current(base, directory)
        if not cfg:
            if background:
                return False
            raise ValueError(PAUSED if auth else DENIED)
        state, pending = _queue(directory, auth)
        if not pending or state["due"] > int(time.time()):
            return False
        path, digest = pending[0]
        retry, failure = 0, ""
        try:
            devices = delivery.paths(False, base, runtime)
            if not devices:
                raise delivery.Failure("offline")
            delivery.telegram_backup(cfg, path, digest, devices[state["tries"] % len(devices)])
        except delivery.Failure as exc:
            retry = exc.retry
            failure = exc.code if re.fullmatch(r"[a-z0-9_]{1,32}", exc.code) else "network"
        except (OSError, ValueError, RuntimeError):
            failure = "archive"
        now = int(time.time())
        previous = state["failure"]
        if failure:
            delay = min(3600, INTERVAL * 2 ** min(state["tries"], 6))
            state.update(failure=failure, tries=min(65535, state["tries"] + 1), due=now + max(delay, retry))
        else:
            state["sent"].append(path.name)
            state.update(last=now, count=state["count"] + 1, failure="", tries=0, due=0)
        config.save(directory / STATE, state)
        upgrade._sync_dir(directory)
        if not failure or not previous:
            events.record("monitor", "backup.telegram", not failure, directory=base)
        if failure:
            raise ValueError(FAILED)
        return True


def run_scheduled(stop, base=config.BASE, runtime=config.RUN):
    last_error = None
    while not stop.is_set():
        if (base / schedule.SCHEDULE).is_file():
            try:
                if (schedule._directory(base) / targets.CHAT).is_file():
                    sync(base=base, runtime=runtime, background=True)
                last_error = None
            except (OSError, ValueError, RuntimeError) as error:
                if str(error) != last_error:
                    last_error = str(error)
                    print("Telegram backup delivery failed. Check backup telegram status.", flush=True)
        stop.wait(INTERVAL)
