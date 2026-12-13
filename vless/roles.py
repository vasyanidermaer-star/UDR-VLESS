"""Confirm a permanent VLESS role change on the running worker before saving it."""
import fcntl
import re
import secrets
import time

from . import chain, config, profiles, switch_trial, versions, wan

FILE = "role-trial.json"
LOCK = ".role-trial.lock"
TTL = 50
NOT_READY = "Дождитесь проверки обоих каналов, маршрута и Kill Switch."
CHANGED = "Профиль изменился. Проверьте каналы и подтвердите смену ролей заново."
REFUSED = "Новый маршрут или Kill Switch не подтверждён. Порядок каналов не сохранён."
revision = chain.revision


def pending(worker, generation, now):
    """A leftover request cannot outlive its writer, its generation or its deadline."""
    try:
        job = config.read(worker / FILE)
        if (job.get("generation") != generation or not config.request_current(job.get("started"), now, TTL)
                or not re.fullmatch("[0-9a-f]{32}", job.get("ticket", ""))
                or not chain.HASH.fullmatch(job.get("expected", ""))):
            return None
        with (worker / LOCK).open("r") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                return job
    except (OSError, ValueError, TypeError, RecursionError, AttributeError):
        pass
    return None


def _worker(slot, runtime):
    return runtime if slot == "primary" else runtime / ("profile-" + slot)


def _path(slot, base):
    return base / ("config.json" if slot == "primary" else profiles.REGISTRY)


def _healthy(slot, entry, base, runtime, *, after):
    path = _path(slot, base)
    generation = path.stat().st_mtime_ns
    worker = _worker(slot, runtime)
    status = config.read(worker / "state.json", {})
    active = status.get("active")
    names = chain.names(slot, entry)
    now = time.monotonic()
    if (len(names) < 2 or not entry.get("enabled", True)
            or status.get("generation") != (after or generation)
            or not config.request_current(status.get("stamp"), now, 25)
            or status.get("mtu_test") or status.get("vision_pending")
            or wan.protection(status) is not True
            or active not in names[:2] or after and active != names[0]
            or switch_trial.pending(worker, generation, now)):
        return False
    for name in names[:2]:
        ms = status.get("latency", {}).get(name)
        if type(ms) not in (int, float) or not 0 <= ms < float("inf"):
            return False
    active6 = (status.get("ipv6") or {}).get("active")
    return (switch_trial._protected(entry, active, names, active6)
            and path.stat().st_mtime_ns == generation)


def _release(worker, ticket):
    # The next monitor pass reloads the persistent order on success or failure.
    # Do not publish a second swap while the old trial still owns state.json.
    (worker / FILE).unlink(missing_ok=True)
    end = time.monotonic() + 10
    while time.monotonic() < end:
        try:
            if config.read(worker / "state.json", {}).get("generation") != ticket:
                break
        except (OSError, ValueError, RecursionError, AttributeError):
            # An unreadable worker report after cleanup cannot undo a durable commit.
            break
        time.sleep(.2)


def swap(slot, expected, base=config.BASE, runtime=config.RUN, timeout=40, *, offline=False):
    from . import core, monitor

    old = versions.current(base, slot)
    if revision(old) != expected:
        raise ValueError(CHANGED)
    swapped = config.reversed_roles(old)
    worker = _worker(slot, runtime)
    if not old.get("enabled", True):
        # A disabled secondary profile has no running path to probe. Never enable it.
        if slot == "primary" or not offline:
            raise ValueError(NOT_READY)
        with core._lock(base / "install.lock", False):
            return versions.replace(base, slot, old, swapped, swapped.get("follow"), ips=swapped["ips"])
    if not worker.is_dir():
        raise ValueError(NOT_READY)
    path = _path(slot, base)
    with (core._lock(base / "install.lock", False),
          core._lock(monitor.mtu_request(base, slot).with_suffix(".lock")),
          core._lock(worker / ".switch-test.lock"), core._lock(worker / LOCK)):
        (worker / FILE).unlink(missing_ok=True)
        candidate = versions.prepare(base, slot, old, swapped, swapped.get("follow"), ips=swapped["ips"])
        with core._lock(base / ".config.lock"):
            if versions.current(base, slot) != old:
                raise ValueError(CHANGED)
            generation = path.stat().st_mtime_ns
            if not _healthy(slot, old, base, runtime, after=False):
                raise ValueError(NOT_READY)
            started = time.monotonic()
            ticket = secrets.token_hex(16)
            job = dict(generation=generation, expected=expected, ticket=ticket, started=started)
            config.save(worker / FILE, job)
        deadline = started + min(timeout, TTL - 5)

        def confirm():
            if (not _healthy(slot, candidate, base, runtime, after=ticket)
                    or time.monotonic() >= deadline or path.stat().st_mtime_ns != generation
                    or pending(worker, generation, time.monotonic()) != job):
                raise ValueError(REFUSED)

        try:
            while time.monotonic() < deadline:
                if path.stat().st_mtime_ns != generation or versions.current(base, slot) != old:
                    raise ValueError(CHANGED)
                if _healthy(slot, candidate, base, runtime, after=ticket):
                    return versions.commit(base, slot, old, candidate, guard=confirm)
                time.sleep(.25)
            raise ValueError(REFUSED)
        finally:
            _release(worker, ticket)
