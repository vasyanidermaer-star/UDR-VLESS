"""Timed and until-failure operator choices. Only the monitor owns routing."""

from contextlib import contextmanager
import fcntl
import hashlib
import json
import math
from pathlib import Path
import secrets
import time

from . import config, profiles, chain

FILENAME = "priority.json"
MIN_SECONDS, MAX_SECONDS = 60, 3600


# The supervisor owns /run/udr-vless and systemd removes it on upgrades.
# Keep only manual choices in a separate private, boot-scoped directory.
LIVE_BASE = config.BASE
LIVE = Path("/run/udr-vless")
MANUAL = Path("/run/udr-vless-manual")


def _manual(runtime):
    if runtime == LIVE:
        return MANUAL / "primary.json"
    if runtime.parent == LIVE and runtime.name in {"profile-" + i for i in profiles.IDS}:
        return MANUAL / (runtime.name + ".json")
    return runtime / "manual.json"


def binding(entry):
    # A change in another profile shares the registry mtime. It must not
    # reset this choice. Reordering or replacing its channels must reset it.
    identity = {k: entry.get(k) for k in ("enabled", "rail", "table", "mark", "main", "backup", "preferred")}
    identity["enabled"] = entry.get("enabled", True)
    identity["preferred"] = entry.get("preferred", "auto")
    identity["extras"] = [s.get("link") for s in entry.get("standbys", [])]
    if "shared" in entry:
        identity["shared"] = entry["shared"]
    return hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()


@contextmanager
def _guard(runtime):
    with (runtime / ".priority.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def _write(runtime, request):
    timed, manual = runtime / FILENAME, _manual(runtime)
    if not runtime.is_dir() and request is None:
        manual.unlink(missing_ok=True)
        return
    with _guard(runtime):
        if request and request.get("until_failure"):
            manual.parent.mkdir(mode=0o700, exist_ok=True)
            config.save(manual, request)
            timed.unlink(missing_ok=True)
        elif request:
            config.save(timed, request)
            manual.unlink(missing_ok=True)
        else:
            timed.unlink(missing_ok=True)
            manual.unlink(missing_ok=True)


@contextmanager
def reorder(runtime, path, before, after, assignment):
    """Keep the same server and expiry for an explicit standby-only swap.

    The caller holds .config.lock, as in set_priority. A failed trial must
    leave the old choice untouched. Other edits still invalidate the choice.
    """
    if not assignment or "main" in assignment:
        yield
        return
    with _guard(runtime):
        request = current(runtime, path.stat().st_mtime_ns, time.monotonic(), before)
        yield
        if not request:
            return
        left, right = assignment
        role = {left: right, right: left}.get(request["role"], request["role"])
        try:
            updated = dict(request, role=role, generation=path.stat().st_mtime_ns)
            if request.get("until_failure"):
                config.save(_manual(runtime), dict(updated, binding=binding(after)))
            elif request["until"] > time.monotonic():
                config.save(runtime / FILENAME, updated)
        except OSError:
            # The configuration is already durable. The worker will ignore
            # the stale generation or binding and resume automatic failover.
            pass


def clear(directory, slot=None):
    """Forget boot-scoped overrides on disable, restore and uninstall."""
    root = LIVE if directory == LIVE_BASE else directory / "run"
    for profile in (slot,) if slot else ("primary", *profiles.IDS):
        if profile != "primary":
            profiles.layout(profile)
        _write(root if profile == "primary" else root / ("profile-" + profile), None)


def withdraw(runtime, expected):
    """Do not revoke a replacement command submitted during network checks."""
    if not expected or not expected.get("until_failure"):
        return False
    try:
        with _guard(runtime):
            file = _manual(runtime)
            if config.read(file, {}) == expected:
                file.unlink()
                return True
    except (OSError, ValueError, RecursionError):
        pass
    return False


def reconcile(runtime, entry):
    try:
        request = config.read(_manual(runtime), {})
        if request and request.get("binding") != binding(entry):
            withdraw(runtime, request)
    except (OSError, AttributeError, ValueError, RecursionError):
        pass


def validate(role, seconds, until_failure=False):
    if type(until_failure) is not bool:
        raise ValueError("Укажите режим ручного выбора.")
    if until_failure:
        if role not in chain.ROLES or type(seconds) is not int or seconds != 0:
            raise ValueError("Для выбора до отказа укажите канал без ограничения времени.")
        return
    if role == "auto" and type(seconds) is int and seconds == 0:
        return
    if role not in chain.ROLES:
        raise ValueError("Выберите основной или резервный канал.")
    config.integer(seconds, MIN_SECONDS, MAX_SECONDS, "Временный приоритет, с")


def current(runtime, generation, now, entry=None):
    try:
        request = config.read(runtime / FILENAME, {})
        until = request.get("until")
        if (request.get("generation") == generation and request.get("role") in chain.ROLES
                and type(until) in (float, int) and now < until <= now + MAX_SECONDS):
            return request
        held = config.read(_manual(runtime), {})
        if (held.get("until_failure") is True and held.get("role") in chain.ROLES
                and isinstance(held.get("id"), str) and len(held["id"]) == 32
                and (held.get("binding") == binding(entry) if entry is not None else held.get("generation") == generation)):
            return held
    except (OSError, ValueError, AttributeError, RecursionError):
        pass
    return None


def public(request):
    if request:
        if request.get("until_failure"):
            return {"role": request["role"], "until_failure": True, "remaining_seconds": None}
        remaining = math.ceil(request["until"] - time.monotonic())
        if remaining > 0:
            return {"role": request["role"], "remaining_seconds": remaining}
    return None


def set_priority(profile, rail, role, seconds, *, until_failure=False, directory=None, runtime=None):
    validate(role, seconds, until_failure)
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
            _write(runtime, None)
            return
        if profile == "primary":
            profiles.require_available_role(directory, role)
        if profile != "primary" and not entry.get("enabled"):
            raise ValueError("Сначала включите профиль.")
        generation = path.stat().st_mtime_ns
        now = time.monotonic()
        state = config.read(runtime / "state.json", {})
        names = chain.names(profile, entry, base=directory)
        if len(names) == 1:
            raise ValueError("Выбор приоритета доступен после добавления резерва.")
        if role not in chain.roles(names):
            raise ValueError("Канал отсутствует в этом профиле.")
        name = names[chain.ROLES.index(role)]
        if state.get("generation") != generation or not 0 <= now - state.get("stamp", -1e9) <= 25:
            raise ValueError("Подождите свежей проверки каналов.")
        if state.get("mtu_test"):
            raise ValueError("Дождитесь окончания теста MTU.")
        ms = state.get("latency", {}).get(name)
        if state.get("active") not in names or type(ms) not in (int, float) or not 0 <= ms < float("inf"):
            raise ValueError("Выбранный канал пока недоступен.")
        from . import switch_trial, wan
        from . import roles
        if switch_trial.pending(runtime, generation, now) or roles.pending(runtime, generation, now):
            raise ValueError("Дождитесь окончания проверки переключения.")
        if until_failure and wan.protection(state) is not True:
            raise ValueError("Нет подтверждения Kill Switch. Проверьте маршрут и повторите выбор.")
        if until_failure:
            _write(runtime, dict(role=role, generation=generation, until_failure=True,
                                 id=secrets.token_hex(16), binding=binding(entry)))
        else:
            _write(runtime, dict(role=role, until=now + seconds, generation=generation))
