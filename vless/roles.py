"""Confirm an order change or idle subscription replacement on the live worker."""
import fcntl
import re
import secrets
import time

from . import chain, config, priority, profiles, switch_trial, versions, wan

FILE = "role-trial.json"
LOCK = ".role-trial.lock"
TTL = 50
NOT_READY = "Дождитесь проверки обоих каналов, маршрута и Kill Switch."
CHANGED = "Профиль изменился. Проверьте каналы и подтвердите смену ролей заново."
REFUSED = "Новый маршрут или Kill Switch не подтверждён. Порядок каналов не сохранён."
revision = chain.revision


def proposed(cfg, job, base=config.BASE):
    if "replace" in job:
        from . import subscription_watch
        return subscription_watch.proposal(cfg, job["replace"], base)
    if "role" not in job and "target" not in job:
        return config.reversed_roles(cfg)
    return chain.exchanged(cfg, job.get("role"), job.get("target"))


def proposed_if_current(cfg, job, owner=None, *, base=config.BASE):
    """Discard a stale or malformed request without interrupting the live worker."""
    if not job:
        return None
    if (("shared" in cfg and "role" not in job) or
            ("shared" not in cfg and not cfg.get("backup"))):
        return None
    try:
        if chain.role_revision(cfg, owner) != job["expected"]:
            return None
        return proposed(cfg, job, base)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, RecursionError):
        return None


def _current(base, slot):
    if slot in profiles.IDS:
        row = profiles.read_registry(base).get(slot, {})
        if "shared" in row:
            return row
    return versions.current(base, slot)


def snapshot(base, slot):
    entry = _current(base, slot)
    owner = config.read(base / "config.json", {}) if "shared" in entry else None
    return entry, chain.role_revision(entry, owner)


def _commit_shared(base, slot, before, after, guard, preserve):
    with (base / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        entries = profiles.read_registry(base)
        if entries.get(slot) != before:
            raise ValueError(CHANGED)
        guard()
        entries[slot] = after
        with preserve:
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
            if (job.get("role") not in chain.ROLES or job.get("target") not in chain.ROLES
                    or job.get("role") == job.get("target")):
                return None
        if "replace" in job:
            change = job["replace"]
            if ("role" in job or not isinstance(job.get("keep"), str) or not isinstance(change, dict)
                    or set(change) != {"role", "node", "address", "revision"} or change["role"] not in chain.ROLES
                    or not isinstance(change["address"], str) or not chain.HASH.fullmatch(change["revision"])
                    or not re.fullmatch("[0-9a-f]{24}", change["node"])):
                return None
        elif "keep" in job and ("role" not in job or "main" in (job["role"], job["target"])
                              or not isinstance(job["keep"], str)):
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


def _healthy(slot, entry, base, runtime, *, after, assignment=None, keep=None, probe=None):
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
    if probe:
        from . import subscription_watch
        if (probe not in chain.roles(names) or active != keep or active not in names
                or status.get("generation") != (after or generation)
                or not subscription_watch.idle(base, runtime, slot, entry, probe, after=after)):
            return False
        target = names[chain.ROLES.index(probe)]
        if target == active or target == (status.get("ipv6") or {}).get("active"):
            return False
        if after:
            quality = status.get("quality", {})
            pids = status.get("pids", {})
            if (not isinstance(quality, dict) or not isinstance(quality.get(target), dict)
                    or quality[target].get("source") != "https" or not isinstance(pids, dict)
                    or type(pids.get(target)) is not int or pids[target] <= 0):
                return False
        check, allowed = ((keep, target) if after else (keep,)), (keep,)
    if assignment:
        first, second = sorted(chain.ROLES.index(key) for key in assignment)
        if second >= len(names):
            return False
        # The old main may already be down. Verify the destination of the
        # handover. For a spare-only edit also prove the same live path.
        chosen = names[first if after else second]
        if first:
            if active != keep or keep not in names:
                return False
            check, allowed = (chosen, keep), (keep,)
        else:
            check, allowed = (chosen,), (chosen,) if after else names
    if "shared" in entry:
        if (status.get("owner_generation") != (base / "config.json").stat().st_mtime_ns
                or status.get("shared_order") != entry["shared"]):
            return False
        from . import links
        owner = config.read(base / "config.json")
        entry = dict(entry, _shared_vision=[dev for key, dev in zip(entry["shared"], names)
                     if links.parse_channel(chain.link_at(owner, key)).get("flow") == "xtls-rprx-vision"])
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
    return _trial(slot, expected, base, runtime, timeout, offline=offline, assignment=assignment, rail=rail)


def replace_idle(slot, expected, replacement, base, runtime, stop, timeout=40):
    """The monitor may try one idle server from a previously authorized source."""
    return _trial(slot, expected, base, runtime, timeout, replacement=replacement, stop=stop)


def _trial(slot, expected, base, runtime, timeout, *, offline=False, assignment=None, rail=None,
           replacement=None, stop=None):
    from . import core, monitor, traffic_mode

    old, current = snapshot(base, slot)
    if current != expected or (rail is not None and old.get("rail") != rail):
        raise ValueError(CHANGED)

    def available():
        if (traffic_mode.status(runtime) or {}).get("phase") in ("pausing", "direct", "resuming", "expired"):
            raise ValueError(NOT_READY)
        if stop is not None and stop.is_set():
            raise ValueError(REFUSED)
        if slot == "primary":
            keys = (replacement["role"],) if replacement else assignment or ("backup",)
            for key in keys:
                profiles.require_available_role(base, key)

    if assignment is not None and (not isinstance(assignment, (tuple, list)) or len(assignment) != 2
                                   or any(key not in chain.ROLES for key in assignment)):
        raise ValueError("Выберите две роли канала.")
    available()
    change = dict(zip(("role", "target"), assignment)) if assignment else {}
    proof = {"assignment": assignment} if assignment else {}
    if replacement is not None:
        change["replace"] = replacement
        proof["probe"] = replacement["role"]
    if "shared" in old and not assignment:
        raise ValueError("Для общего профиля выберите две роли.")
    swapped = proposed(old, change, base)
    worker = _worker(slot, runtime)
    if not old.get("enabled", True):
        # A disabled secondary profile has no running path to probe. Never enable it.
        if slot == "primary" or not offline or "shared" in old:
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
            if snapshot(base, slot) != (old, expected):
                raise ValueError(CHANGED)
            generation = path.stat().st_mtime_ns
            if replacement or assignment and "main" not in assignment:
                state = config.read(worker / "state.json", {})
                if not isinstance(state, dict):
                    raise ValueError(NOT_READY)
                proof["keep"] = change["keep"] = state.get("active")
            if not _healthy(slot, old, base, runtime, after=False, **proof):
                raise ValueError(NOT_READY)
            started = time.monotonic()
            ticket = secrets.token_hex(16)
            job = dict(generation=generation, expected=expected, ticket=ticket, started=started, **change)
            config.save(worker / FILE, job)
        deadline = started + min(timeout, TTL - 5)

        def confirm():
            available()
            if snapshot(base, slot) != (old, expected):
                raise ValueError(CHANGED)
            if (not _healthy(slot, candidate, base, runtime, after=ticket, **proof)
                    or time.monotonic() >= deadline or path.stat().st_mtime_ns != generation
                    or pending(worker, generation, time.monotonic()) != job):
                raise ValueError(REFUSED)

        try:
            while time.monotonic() < deadline:
                if stop is not None and stop.is_set():
                    raise ValueError(REFUSED)
                if path.stat().st_mtime_ns != generation or snapshot(base, slot) != (old, expected):
                    raise ValueError(CHANGED)
                if _healthy(slot, candidate, base, runtime, after=ticket, **proof):
                    if replacement:
                        from . import subscriptions
                        with subscriptions._locked(base):
                            if proposed(old, change, base) != swapped:
                                raise ValueError(CHANGED)
                            return versions.commit(base, slot, old, candidate, guard=confirm)
                    preserve = priority.reorder(worker, path, old, candidate, assignment)
                    if "shared" in old:
                        return _commit_shared(base, slot, old, candidate, confirm, preserve)
                    return versions.commit(base, slot, old, candidate, guard=confirm, preserve=preserve)
                time.sleep(.25)
            raise ValueError(REFUSED)
        finally:
            _release(worker, ticket)
