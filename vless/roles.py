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


def proposed(cfg, job):
    if "role" not in job and "target" not in job:
        return config.reversed_roles(cfg)
    return chain.exchanged(cfg, job.get("role"), job.get("target"))


def proposed_if_current(cfg, job):
    """Discard a stale or malformed request without interrupting the live worker."""
    if not job or revision(cfg) != job["expected"]:
        return None
    if (("shared" in cfg and "role" not in job) or
            ("shared" not in cfg and not cfg.get("backup"))):
        return None
    try:
        return proposed(cfg, job)
    except (ValueError, KeyError, TypeError, IndexError):
        return None


def _current(base, slot):
    if slot in profiles.IDS:
        row = profiles.read_registry(base).get(slot, {})
        if "shared" in row:
            return row
    return versions.current(base, slot)


def _commit_shared(base, slot, before, after, guard):
    with (base / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        entries = profiles.read_registry(base)
        if entries.get(slot) != before:
            raise ValueError(CHANGED)
        guard()
        entries[slot] = after
        config.save(base / profiles.REGISTRY, entries)
    return True


def pending(worker, generation, now):
    """A leftover request cannot outlive its writer, its generation or its deadline."""
    try:
        job = config.read(worker / FILE)
        if (job.get("generation") != generation or not config.request_current(job.get("started"), now, TTL)
                or not re.fullmatch("[0-9a-f]{32}", job.get("ticket", ""))
                or not chain.HASH.fullmatch(job.get("expected", ""))):
            return None
        if "role" in job or "target" in job:
            if (job.get("role") not in chain.ROLES or job.get("target") not in config.ROLES
                    or job.get("role") == job.get("target")):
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


def _healthy(slot, entry, base, runtime, *, after, assignment=None):
    path = _path(slot, base)
    generation = path.stat().st_mtime_ns
    worker = _worker(slot, runtime)
    status = config.read(worker / "state.json", {})
    if (not isinstance(status, dict) or not isinstance(status.get("latency"), dict)
            or not isinstance(status.get("ipv6") or {}, dict)):
        return False
    # The worker opens the IPv6 guard only when its TUN probe completes.
    # Don't commit halfway through the transition between two rulesets.
    if after and (status.get("ipv6") or {}).get("status") == "checking":
        return False
    active = status.get("active")
    names = chain.names(slot, entry, base=base)
    if len(names) < 2:
        return False
    check = names[:2]
    allowed = names[:1] if after else names[:2]
    if assignment:
        role, target = assignment
        # The old main may already be down. Verify the destination of
        # the handover, not the failed server it is replacing.
        main = target == "main" or role == "main"
        chosen = names[(0 if main else 1) if after else chain.ROLES.index("backup" if role == "main" else role)]
        check = (chosen,)
        allowed = ((chosen,) if main else names[:2]) if after else names
    if "shared" in entry:
        if (status.get("owner_generation") != (base / "config.json").stat().st_mtime_ns
                or status.get("shared_order") != entry["shared"]):
            return False
        from . import links
        owner = config.read(base / "config.json")
        entry = dict(entry, _shared_vision=[dev for key, dev in zip(entry["shared"], names)
                     if links.parse_vless(chain.link_at(owner, key)).get("flow") == "xtls-rprx-vision"])
    now = time.monotonic()
    if (not entry.get("enabled", True)
            or status.get("generation") != (after or generation)
            or not config.request_current(status.get("stamp"), now, 25)
            or status.get("mtu_test") or status.get("vision_pending")
            or wan.protection(status) is not True
            or active not in allowed
            or switch_trial.pending(worker, generation, now)):
        return False
    for name in check:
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


def swap(slot, expected, base=config.BASE, runtime=config.RUN, timeout=40, *, offline=False, assignment=None, rail=None):
    from . import core, monitor

    old = _current(base, slot)
    if revision(old) != expected or (rail is not None and old.get("rail") != rail):
        raise ValueError(CHANGED)

    def available():
        if slot == "primary":
            for key in assignment or ("backup",):
                profiles.require_available_role(base, key)

    available()
    change = dict(zip(("role", "target"), assignment)) if assignment else {}
    proof = {"assignment": assignment} if assignment else {}
    if "shared" in old and not assignment:
        raise ValueError("Для общего профиля выберите две роли.")
    swapped = proposed(old, change)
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
        candidate = (swapped if "shared" in old else
                     versions.prepare(base, slot, old, swapped, swapped.get("follow"), ips=swapped["ips"]))
        with core._lock(base / ".config.lock"):
            available()
            if _current(base, slot) != old:
                raise ValueError(CHANGED)
            generation = path.stat().st_mtime_ns
            if not _healthy(slot, old, base, runtime, after=False, **proof):
                raise ValueError(NOT_READY)
            started = time.monotonic()
            ticket = secrets.token_hex(16)
            job = dict(generation=generation, expected=expected, ticket=ticket, started=started, **change)
            config.save(worker / FILE, job)
        deadline = started + min(timeout, TTL - 5)

        def confirm():
            available()
            if (not _healthy(slot, candidate, base, runtime, after=ticket, **proof)
                    or time.monotonic() >= deadline or path.stat().st_mtime_ns != generation
                    or pending(worker, generation, time.monotonic()) != job):
                raise ValueError(REFUSED)

        try:
            while time.monotonic() < deadline:
                if path.stat().st_mtime_ns != generation or _current(base, slot) != old:
                    raise ValueError(CHANGED)
                if _healthy(slot, candidate, base, runtime, after=ticket, **proof):
                    if "shared" in old:
                        return _commit_shared(base, slot, old, candidate, confirm)
                    return versions.commit(base, slot, old, candidate, guard=confirm)
                time.sleep(.25)
            raise ValueError(REFUSED)
        finally:
            _release(worker, ticket)
