"""Expiring operator preference. The monitor still owns routing and failover."""

import fcntl
import math
import time

from . import config, profiles, chain

FILENAME = "priority.json"
MIN_SECONDS, MAX_SECONDS = 60, 3600


def validate(role, seconds):
    if role == "auto" and type(seconds) is int and seconds == 0:
        return
    if role not in chain.ROLES:
        raise ValueError("Выберите основной или резервный канал.")
    config.integer(seconds, MIN_SECONDS, MAX_SECONDS, "Временный приоритет, с")


def current(runtime, generation, now):
    try:
        request = config.read(runtime / FILENAME, {})
        until = request.get("until")
        if (request.get("generation") == generation and request.get("role") in chain.ROLES
                and type(until) in (float, int) and now < until <= now + MAX_SECONDS):
            return request
    except (OSError, ValueError, AttributeError):
        pass
    return None


def public(request):
    if request:
        remaining = math.ceil(request["until"] - time.monotonic())
        if remaining > 0:
            return {"role": request["role"], "remaining_seconds": remaining}
    return None


def set_priority(profile, rail, role, seconds, *, directory=None, runtime=None):
    validate(role, seconds)
    directory = config.BASE if directory is None else directory
    runtime = config.RUN if runtime is None else runtime
    if profile == "primary":
        path = directory / "config.json"
    else:
        profiles.layout(profile)
        path = directory / profiles.REGISTRY
        runtime = runtime / ("profile-" + profile)
    with (directory / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if profile == "primary":
            entry = config.read(path, {})
        else:
            entry = profiles.read_registry(directory).get(profile, {})
        if not entry or entry.get("rail") != rail:
            raise ValueError("Профиль изменился. Обновите список.")
        if role == "auto":
            (runtime / FILENAME).unlink(missing_ok=True)
            return
        if profile != "primary" and not entry.get("enabled"):
            raise ValueError("Сначала включите профиль.")
        generation = path.stat().st_mtime_ns
        now = time.monotonic()
        state = config.read(runtime / "state.json", {})
        names = chain.names(profile, entry)
        if len(names) == 1:
            raise ValueError("Выбор приоритета доступен после добавления резерва.")
        if role not in chain.roles(names):
            raise ValueError("Канал отсутствует в этом профиле.")
        name = names[chain.ROLES.index(role)]
        if state.get("generation") != generation or not 0 <= now - state.get("stamp", -1e9) <= 25:
            raise ValueError("Подождите свежей проверки каналов.")
        if state.get("mtu_test"):
            raise ValueError("Дождитесь окончания теста MTU.")
        if state.get("active") not in names or state.get("latency", {}).get(name) is None:
            raise ValueError("Выбранный канал пока недоступен.")
        config.save(runtime / FILENAME, {"role": role, "until": now + seconds, "generation": generation})
