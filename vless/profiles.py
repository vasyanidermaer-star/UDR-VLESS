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


def set_profile(profile, route, main, backup):
    names, _ = layout(profile)
    base = config.BASE
    with (base / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        registry = read_registry(base)
        previous = registry.get(profile, {})
        primary = config.read(base / "config.json")
        check_primary_endpoints(primary.get("ips", []))
        route = pbr._validate(route)
        if pbr.detect(route["rail"]) != route:
            raise ValueError("Настройка UniFi изменилась во время ввода.")
        if overlaps(route, primary):
            raise ValueError("Этот профиль UniFi пересекается с основным маршрутом.")
        require_available(route, registry, profile)
        if previous and any(previous[key] != route[key] for key in ("rail", "table", "mark")):
            raise ValueError("Для другого профиля UniFi выберите отдельный ID.")
        current = dict(route, enabled=True, main=main.strip(), backup=backup.strip(),
                       mtu=previous.get("mtu", 1400), recover=previous.get("recover", 60))
        if "latency_limit_ms" in previous:
            current["latency_limit_ms"] = config.latency_limit(previous)
        current["ips"] = [config.link_ip(role, current[role], server["host"], previous)
                          for role, server in zip(config.ROLES, config.settings(current))]
        config.check(base, config.render(current, current["ips"], names), names)
        pbr.check_routes(route, names)
        if not previous or not previous.get("enabled"):
            registry[profile] = dict(current, enabled=False)
            config.save(base / REGISTRY, registry)
            pbr.reconcile(route, None, names)
        registry[profile] = current
        config.save(base / REGISTRY, registry)


def disable(profile):
    layout(profile)
    base = config.BASE
    with (base / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        registry = read_registry(base)
        if profile not in registry:
            raise ValueError("Такого профиля нет.")
        registry[profile]["enabled"] = False
        config.save(base / REGISTRY, registry)


def swap_roles(profile):
    names, _ = layout(profile)
    base = config.BASE
    with (base / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        registry = read_registry(base)
        if profile not in registry:
            raise ValueError("Такого профиля нет.")
        swapped = config.reversed_roles(registry[profile])
        config.check(base, config.render(swapped, swapped["ips"], names), names)
        registry[profile] = swapped
        config.save(base / REGISTRY, registry)


def set_latency_limit(profile, value):
    layout(profile)
    base = config.BASE
    with (base / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        registry = read_registry(base)
        if profile not in registry:
            raise ValueError("Такого профиля нет.")
        entry = dict(registry[profile], latency_limit_ms=value)
        config.latency_limit(entry)
        if entry != registry[profile]:
            registry[profile] = entry
            config.save(base / REGISTRY, registry)


def remove(profile):
    names, _ = layout(profile)
    base = config.BASE
    with worker_lock(profile), (base / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        registry = read_registry(base)
        if profile not in registry:
            raise ValueError("Такого профиля нет.")
        route = registry[profile]
        if route["enabled"] or pbr.rail_in_use(route):
            raise ValueError("Отключите маршрут и удалите связанное правило PBR в UniFi.")
        pbr.cleanup(route, names)
        del registry[profile]
        config.save(base / REGISTRY, registry)


def status():
    result = {}
    for profile, entry in sorted(read_registry(config.BASE).items()):
        state = config.read(config.RUN / ("profile-" + profile) / "state.json", {})
        names, _ = layout(profile)
        active = state.get("active")
        fresh = 0 <= time.monotonic() - state.get("stamp", -1e9) < 30
        result[profile] = {key: entry[key] for key in ("rail", "table", "mark", "enabled")}
        result[profile]["active"] = config.ROLES[names.index(active)] if fresh and active in names else None
        result[profile]["latency_limit_ms"] = config.latency_limit(entry)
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
