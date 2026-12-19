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
COLD_START_SLOTS = 2  # Parallel initial batches of independent secondary profiles.
IDS = tuple(str(i) for i in range(1, 9))
RESERVED = "Этот резерв выделен дополнительным маршрутам. Сначала снимите ограничение в общих профилях."
INVALID_ONLY = "Выберите хотя бы один резерв для дополнительных маршрутов. Основной канал остаётся доступен владельцу."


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
    for entry in value.values():
        if "shared" in entry:
            from . import chain
            chain.shared_names(entry["shared"])
            if any(k in entry for k in ("main", "backup", "standbys", "single", "same_ip", "ips", "follow", "compat_targets")):
                raise ValueError("У общего маршрута не должно быть собственных ссылок VLESS.")
        if "only" in entry and (entry["only"] is not True or not any(
                role != "main" for role in entry.get("shared", []))):
            raise ValueError(INVALID_ONLY)
    return value


def route_only(registry):
    """Reservations follow owner roles and survive a temporary pause of a borrower."""
    return {role for entry in registry.values() if entry.get("only")
            for role in entry["shared"] if role != "main"}


def eligible(latency, reserved, devices=None):
    """Keep probes and processes alive. Filter only the primary route's candidates."""
    if not reserved:
        return latency
    from . import chain
    devices = devices or chain.layout("primary", count=chain.LIMIT)[0]
    blocked = {dev for role, dev in zip(chain.ROLES, devices) if role in reserved}
    return {name: None if name in blocked else ms for name, ms in latency.items()}


def require_available_role(directory, role):
    if role not in ("main", "auto") and role in route_only(read_registry(directory)):
        raise ValueError(RESERVED)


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


def set_profile(profile, route, main, backup, *, existing=None, single=False, same_ip=False):
    from . import versions

    names, _ = layout(profile)
    base = config.BASE
    with (base / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        registry = read_registry(base)
        previous = registry.get(profile, {})
        if "shared" in previous:
            raise ValueError("У этого профиля общие каналы. Измените их выбор или создайте отдельный профиль.")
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
        config.select_address_mode(current, same_ip, bool(main.strip() or backup.strip()))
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
            kept = chain.keep_following(previous or {}, current)
            if kept:
                current["follow"] = kept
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


def set_shared(profile, route, selected, *, existing=None, only=None):
    """Bind another UniFi table to a priority list of primary Xray TUNs."""
    from . import chain, priority

    layout(profile)
    chain.shared_names(selected)
    if only is not None and type(only) is not bool:
        raise ValueError(INVALID_ONLY)
    base = config.BASE
    with (base / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        registry = read_registry(base)
        old = registry.get(profile)
        if existing is not None and (old is not None) != existing:
            raise ValueError("Список профилей изменился. Обновите его.")
        primary = config.read(base / "config.json")
        names = chain.shared_names(selected, primary)
        if not config.configured(primary) or not set(names) <= set(chain.names("primary", primary)):
            raise ValueError("Выбранный канал отсутствует в основном профиле.")
        binding = pbr._validate(route)
        if pbr.detect(binding["rail"]) != binding:
            raise ValueError("Настройка UniFi изменилась во время ввода.")
        pbr.require_dedicated(binding)
        if binding["wan"] != primary["wan"] or overlaps(binding, primary):
            raise ValueError("Нужен отдельный профиль UniFi с тем же WAN.")
        require_available(binding, registry, profile)
        if old is not None and ("shared" not in old or pbr._validate(old) != binding):
            raise ValueError("Для другого режима или правила UniFi выберите отдельный ID.")
        current = dict(old or {}, **binding, enabled=True, shared=list(selected))
        if only is not None:
            if only:
                current["only"] = True
            else:
                current.pop("only", None)
        if current.get("only") and not any(role != "main" for role in selected):
            raise ValueError(INVALID_ONLY)
        current.setdefault("recover", 60)
        physical = chain.layout("primary", count=chain.LIMIT)[0]
        pbr.check_routes(binding, physical)
        if current == old:
            return
        reserved = route_only({**registry, profile: current})
        if reserved != route_only(registry):
            from . import roles, wan
            if config.preference(primary) in reserved:
                raise ValueError("Сначала верните автоматический приоритет в основном профиле.")
            if roles.pending(config.RUN, (base / "config.json").stat().st_mtime_ns, time.monotonic()):
                raise ValueError("Дождитесь окончания смены ролей VLESS.")
            wan.forget(base, "primary", primary)
            priority.clear(base, "primary")
        if not old or not old.get("enabled"):
            registry[profile] = dict(current, enabled=False)
            config.save(base / REGISTRY, registry)
            pbr.reconcile(current, None, physical)
        if old:
            from . import wan
            wan.forget(base, profile, old)
            priority.clear(base, profile)
        registry[profile] = current
        config.save(base / REGISTRY, registry)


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


def swap_roles(profile, *, rail=None, expected=None):
    from . import roles

    layout(profile)
    entry = _entry(read_registry(config.BASE), profile, rail)
    if "shared" in entry:
        from . import chain
        owner = config.read(config.BASE / "config.json", {})
        current = chain.role_revision(entry, owner)
        return roles.swap(profile, current if expected is None else expected, config.BASE, config.RUN,
                          assignment=("main", "backup"), rail=entry["rail"], offline=True)
    roles.swap(profile, roles.revision(entry) if expected is None else expected,
               config.BASE, config.RUN, offline=True)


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
        from . import guard_policy
        guard_policy.cleanup(base, route)
        versions.forget(base, profile)
        primary = config.read(base / "config.json", {})
        if route.get("only"):
            wan.forget(base, "primary", primary)
        if profile in primary.get("display", {}):
            del primary["display"][profile]
            config.save(base / "config.json", primary)
        del registry[profile]
        config.save(base / REGISTRY, registry)


def status(directory=None, runtime=None):
    from . import events, priority, wan, chain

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
        names = chain.names(profile, entry, base=directory)
        active = state.get("active")
        fresh = (state.get("generation") == generation
                 and 0 <= time.monotonic() - state.get("stamp", -1e9) <= 25)
        result[profile] = {key: entry[key] for key in ("rail", "table", "mark", "enabled")}
        if "shared" in entry:
            result[profile]["shared"] = list(entry["shared"])
            result[profile]["only"] = entry.get("only", False)
        if entry.get("same_ip"):
            result[profile]["same_ip"] = True
        result[profile]["active"] = (chain.ROLES[names.index(active)]
                                     if fresh and entry["enabled"] and active in names else None)
        latency = state.get("latency", {}) if fresh and entry["enabled"] else {}
        timings = {}
        for role, name in zip(chain.ROLES, names):
            ms = latency.get(name)
            timings[role] = ms if type(ms) in (int, float) and 0 <= ms < float("inf") else None
        result[profile]["latency_ms"] = timings
        result[profile]["kill_switch"] = wan.protection(state) if fresh and entry["enabled"] else None
        from . import guard_policy
        if fresh and entry["enabled"] and (mode := guard_policy.live_mode(state)):
            result[profile]["native_mode"] = mode
        result[profile]["active_ok"] = bool(state.get("pbr_ok") is True
                                            and timings.get(result[profile]["active"]) is not None)
        if fresh and entry["enabled"] and wan.leased(state):
            result[profile]["emergency_wan"] = True
        result[profile].update(config.checks(entry))
        if "compat_targets" in entry:
            result[profile]["custom_target_count"] = len(config.probe_addresses(entry["compat_targets"]))
        result[profile]["latency_limit_ms"] = config.latency_limit(entry)
        result[profile]["loss_limit_pct"] = config.loss_limit(entry)
        result[profile]["following"] = bool(entry.get("follow"))
        if len(names) != 2:
            result[profile]["roles"] = list(chain.roles(names))
        result[profile]["quality"] = ({role: state.get("quality", {}).get(name)
                                        for role, name in zip(chain.ROLES, names)}
                                       if fresh and entry["enabled"] else {})
        if fresh and entry["enabled"] and (history := events.switches(state.get("history"))):
            result[profile]["history"] = history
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
