"""Registry and supervision of additional dedicated UniFi PBR profiles."""

from contextlib import contextmanager
import fcntl
import ipaddress
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

from . import config, pbr

REGISTRY = "profiles.json"
IDS = tuple(str(i) for i in range(1, 9))


def layout(profile):
    if profile not in IDS:
        raise ValueError("ID профиля — число от 1 до 8.")
    slot = int(profile)
    names = ("vlr%sm" % profile, "vlr%sb" % profile)
    ips = {name: "198.18.253.%d" % (2 * slot + offset + 1)
           for offset, name in enumerate(names)}
    return names, ips


def read_registry(directory=config.BASE):
    value = config.read(directory / REGISTRY, {})
    if not isinstance(value, dict) or set(value) - set(IDS) or not all(
            isinstance(entry, dict) for entry in value.values()):
        raise ValueError("Некорректный список PBR-профилей.")
    return value


def overlaps(first, second):
    return (first["rail"] == second["rail"] or first["table"] == second["table"]
            or pbr.marks_overlap(first["mark"], second["mark"]))


def require_available(route, registry, except_id=None):
    for profile, entry in registry.items():
        if profile != except_id and overlaps(route, entry):
            raise ValueError("Профиль UniFi, таблица или метка уже заняты маршрутом " + profile)


def check_primary_endpoints(ips):
    if any(ipaddress.IPv4Address(ip) in config.TUN_NETWORK for ip in ips):
        raise ValueError("IPv4 сервера основного маршрута совпадает с диапазоном дополнительных TUN.")


@contextmanager
def worker_lock(profile):
    layout(profile)
    config.RUN.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (config.RUN / ("profile-" + profile + ".lock")).open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def set_profile(profile, route, main, backup, *, existing=None, single=False):
    from . import versions

    names, _ = layout(profile)
    base = config.BASE
    with (base / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        registry = read_registry(base)
        previous = registry.get(profile, {})
        if existing is not None and (profile in registry) != existing:
            raise ValueError("Список профилей изменился. Обновите его.")
        primary = config.read(base / "config.json")
        check_primary_endpoints(primary.get("ips", []))
        route = pbr._validate(route)
        if pbr.detect(route["rail"]) != route:
            raise ValueError("Настройка UniFi изменилась во время ввода.")
        pbr.require_dedicated(route)
        if overlaps(route, primary):
            raise ValueError("Этот профиль UniFi пересекается с основным маршрутом.")
        require_available(route, registry, profile)
        if previous and any(previous[key] != route[key] for key in ("rail", "table", "mark")):
            raise ValueError("Для другого профиля UniFi выберите отдельный ID.")
        current = {**previous, **route, "enabled": True,
                   "main": main.strip() or previous.get("main", ""),
                   "backup": backup.strip() or previous.get("backup", "")}
        config.select_mode(current, single)
        current.setdefault("mtu", 1400)
        current.setdefault("recover", 60)
        current["ips"] = [config.link_ip(role, current[role], server["host"], previous)
                          for role, server in zip(config.ROLES, config.settings(current))]
        from . import chain
        names = chain.names(profile, current)
        chain.check(base, profile, current)
        pbr.check_routes(route, names)
        if main.strip() or backup.strip():
            current.pop("follow", None)
        versions.remember(base, profile, previous, current)
        if not previous or not previous.get("enabled"):
            registry[profile] = dict(current, enabled=False)
            config.save(base / REGISTRY, registry)
            pbr.reconcile(route, None, names)
        if current != previous:
            registry[profile] = current
            config.save(base / REGISTRY, registry)


def _entry(registry, profile, rail):
    entry = registry.get(profile)
    if entry is None:
        raise ValueError("Такого профиля нет.")
    if rail is not None and rail != entry["rail"]:
        raise ValueError("Профиль изменился. Обновите список.")
    return entry


def disable(profile, *, rail=None):
    layout(profile)
    base = config.BASE
    with (base / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        registry = read_registry(base)
        entry = _entry(registry, profile, rail)
        if entry.get("enabled"):
            from . import priority, wan
            priority.clear(base, profile)
            wan.forget(base, profile, entry)
            entry["enabled"] = False
            config.save(base / REGISTRY, registry)


def swap_roles(profile, *, rail=None):
    from . import versions

    names, _ = layout(profile)
    base = config.BASE
    with (base / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        registry = read_registry(base)
        swapped = config.reversed_roles(_entry(registry, profile, rail))
        from . import chain
        chain.check(base, profile, swapped)
        versions.remember(base, profile, registry[profile], swapped)
        registry[profile] = swapped
        config.save(base / REGISTRY, registry)


def set_quality(profile, latency_limit_ms=None, loss_limit_pct=None, *, rail=None, **options):
    from . import versions

    if set(options) - config.CHECK_BOUNDS.keys():
        raise ValueError("Проверьте параметры контроля каналов.")
    options = {k: v for k, v in options.items() if v is not None}
    if latency_limit_ms is None and loss_limit_pct is None and not options:
        raise ValueError("Укажите хотя бы один порог качества.")
    layout(profile)
    base = config.BASE
    with (base / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        registry = read_registry(base)
        entry = _entry(registry, profile, rail).copy()
        if latency_limit_ms is not None:
            entry["latency_limit_ms"] = latency_limit_ms
        if loss_limit_pct is not None:
            entry["loss_limit_pct"] = loss_limit_pct
        entry.update(options)
        config.checks(entry)
        config.latency_limit(entry)
        config.loss_limit(entry)
        if entry != registry[profile]:
            versions.remember(base, profile, registry[profile], entry)
            registry[profile] = entry
            config.save(base / REGISTRY, registry)


def remove(profile, *, rail=None):
    from . import versions

    names, _ = layout(profile)
    base = config.BASE
    with worker_lock(profile), (base / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        registry = read_registry(base)
        route = _entry(registry, profile, rail)
        if not route["enabled"]:
            from . import ipv6
            ipv6.cleanup(base, profile, route)
        if route["enabled"] or pbr.rail_in_use(route):
            raise ValueError("Отключите маршрут и удалите связанное правило PBR в UniFi.")
        from . import priority, wan
        priority.clear(base, profile)
        wan.forget(base, profile, route)
        from . import chain
        pbr.cleanup(route, chain.names(profile, route))
        versions.forget(base, profile)
        del registry[profile]
        config.save(base / REGISTRY, registry)


def status(directory=None, runtime=None):
    from . import priority, wan, chain

    directory = config.BASE if directory is None else directory
    runtime = config.RUN if runtime is None else runtime
    try:
        generation = (directory / REGISTRY).stat().st_mtime_ns
    except FileNotFoundError:
        return {}
    result = {}
    for profile, entry in sorted(read_registry(directory).items()):
        worker = runtime / ("profile-" + profile)
        state = config.read(worker / "state.json", {})
        names = chain.names(profile, entry)
        active = state.get("active")
        fresh = (state.get("generation") == generation
                 and 0 <= time.monotonic() - state.get("stamp", -1e9) <= 25)
        result[profile] = {key: entry[key] for key in ("rail", "table", "mark", "enabled")}
        result[profile]["active"] = (chain.ROLES[names.index(active)]
                                     if fresh and entry["enabled"] and active in names else None)
        latency = state.get("latency", {}) if fresh and entry["enabled"] else {}
        timings = {}
        for role, name in zip(chain.ROLES, names):
            ms = latency.get(name)
            timings[role] = ms if type(ms) in (int, float) and 0 <= ms < float("inf") else None
        result[profile]["latency_ms"] = timings
        result[profile]["kill_switch"] = wan.protection(state) if fresh and entry["enabled"] else None
        result[profile]["active_ok"] = bool(state.get("pbr_ok") is True
                                            and timings.get(result[profile]["active"]) is not None)
        if fresh and entry["enabled"] and wan.leased(state):
            result[profile]["emergency_wan"] = True
        result[profile].update(config.checks(entry))
        result[profile]["latency_limit_ms"] = config.latency_limit(entry)
        result[profile]["loss_limit_pct"] = config.loss_limit(entry)
        result[profile]["following"] = bool(entry.get("follow"))
        if len(names) != 2:
            result[profile]["roles"] = list(chain.roles(names))
        result[profile]["quality"] = ({role: state.get("quality", {}).get(name)
                                        for role, name in zip(chain.ROLES, names)}
                                       if fresh and entry["enabled"] else {})
        request = priority.current(worker, generation, time.monotonic(), entry) if fresh and entry["enabled"] else None
        result[profile]["temporary_priority"] = priority.public(request)
    return result


class Workers:
    def __init__(self):
        self.children = {}

    def refresh(self):
        registry = read_registry(config.BASE)
        wanted = {profile for profile, entry in registry.items()
                  if entry.get("enabled") or pbr.rail_in_use(entry)}
        for profile, proc in list(self.children.items()):
            if proc.poll() is not None:
                del self.children[profile]
            elif profile not in wanted:
                proc.terminate()
        for profile in sorted(wanted):
            if profile not in self.children:
                entry = Path(__file__).resolve().parents[1] / "ctl.py"
                self.children[profile] = subprocess.Popen(
                    [sys.executable, "-IB", str(entry), "run-profile", profile],
                    stdin=subprocess.DEVNULL, start_new_session=True)

    def close(self):
        for proc in self.children.values():
            if proc.poll() is None:
                proc.terminate()
        deadline = time.monotonic() + 8
        for proc in self.children.values():
            try:
                proc.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
