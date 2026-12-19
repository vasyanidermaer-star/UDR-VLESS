"""One-shot restarts on a verified alternative or with a confirmed, guarded pause."""
import fcntl
import time

from . import config, profiles, chain

FILE = "restart.json"
COOLDOWN = 60
MAX_AGE = 20


def independent(slot, role, directory):
    if slot != "primary":
        return True
    return not any(row.get("enabled") and role in row.get("shared", ())
                   for row in profiles.read_registry(directory).values())


def unused_by_groups(slot, role, directory, runtime, generation):
    """Recheck the group snapshots before stopping even an owner's idle TUN."""
    if slot != "primary":
        return True
    try:
        registry = directory / profiles.REGISTRY
        version = registry.stat().st_mtime_ns if registry.exists() else None
        dev, = chain.shared_names([role], config.read(directory / "config.json", {}))
        for key, row in profiles.read_registry(directory).items():
            if not row.get("enabled") or role not in row.get("shared", ()):
                continue
            state = config.read(runtime / ("profile-" + key) / "state.json", {})
            if (state.get("shared") is not True or state.get("pbr_ok") is not True
                    or state.get("generation") != version or state.get("owner_generation") != generation
                    or not 0 <= time.monotonic() - state.get("stamp", -1e9) <= MAX_AGE
                    or state.get("active") == dev or state.get("ipv6", {}).get("active") == dev):
                return False
        return version == (registry.stat().st_mtime_ns if registry.exists() else None)
    except (OSError, ValueError, TypeError, AttributeError, RecursionError):
        return False


def request(slot, rail, role, directory=config.BASE, runtime=config.RUN, *, allow_pause=False):
    if role not in chain.ROLES:
        raise ValueError("Выберите канал.")
    primary = slot == "primary"
    if not primary:
        profiles.layout(slot)
    worker = runtime if primary else runtime / ("profile-" + slot)
    path = directory / ("config.json" if primary else profiles.REGISTRY)
    with (directory / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        item = config.read(path, {}) if primary else profiles.read_registry(directory).get(slot, {})
        if (not item.get("main") or item.get("rail") != rail or (not primary and not item.get("enabled"))):
            raise ValueError("Обновите список профилей.")
        state = config.read(worker / "state.json", {})
        now = time.monotonic()
        generation = path.stat().st_mtime_ns
        from . import roles
        if (state.get("generation") != generation or not 0 <= now - state.get("stamp", -1e9) <= 25
                or state.get("mtu_test") or roles.pending(worker, generation, now)):
            raise ValueError("Дождитесь следующей проверки каналов.")
        if now < config.read(worker / FILE, {}).get("time", -1e9) + COOLDOWN:
            raise ValueError("Разрешён один перезапуск профиля в минуту.")
        names = chain.names(slot, item)
        latency = state.get("latency", {})
        if primary:
            reserved = profiles.route_only(profiles.read_registry(directory))
            if role in reserved:
                raise ValueError(profiles.RESERVED)
            latency = profiles.eligible(latency, reserved, names)
        if role not in chain.roles(names):
            raise ValueError("Канал отсутствует в этом профиле.")
        if allow_pause is True:
            if not independent(slot, role, directory):
                raise ValueError("Канал используется общим маршрутом. Перезапуск с перерывом отменён.")
            if state.get("pbr_ok") is not True or state.get("kill_switch") is not True or state.get("wan_until"):
                raise ValueError("Для перезапуска с перерывом нужна подтверждённая блокировка при отказе.")
        elif not any(n != names[chain.ROLES.index(role)] and latency.get(n) is not None
                     for n in names):
            raise ValueError("Нет другого доступного канала. Перезапуск отменён.")
        elif not unused_by_groups(slot, role, directory, runtime, generation):
            raise ValueError("Проверьте активный канал и состояние общих маршрутов. Перезапуск отменён.")
        config.save(worker / FILE, dict(role=role, time=now, generation=generation, pause=allow_pause is True))


def take(runtime, generation, last, now, *, detailed=False):
    try:
        entry = config.read(runtime / FILE, {})
        stamp = entry.get("time", -1e9)
        if (entry.get("generation") == generation and entry.get("role") in chain.ROLES
                and type(stamp) in (float, int) and stamp > last and stamp <= now <= stamp + MAX_AGE):
            return (entry if detailed else entry["role"]), stamp
    except (OSError, AttributeError, ValueError, TypeError):
        pass
    return None, last


def prepare(policy, requested, latency, *, allow_pause=False):
    """Prefer a tested alternative. The normal FIB check still has the final say."""
    if requested not in chain.roles(policy.names):
        return None
    index = chain.ROLES.index(requested)
    other = next((name for name in (policy.active, *policy.names)
                  if name and name != policy.names[index] and latency.get(name) is not None), None)
    if not other and allow_pause is not True:
        return None
    policy.active = other
    policy.failed = 0
    policy.reset_quality()
    policy.reason = "restart"
    return policy.names[index]


def confirmed(target, active, pbr_ok, latency, *, pause, guard, status6):
    if not target or not pbr_ok or target == active:
        return False
    if active:
        return latency.get(active) is not None
    return pause is True and guard is True and status6.get("status") in ("blocked", "no_channel")
