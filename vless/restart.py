"""One-shot restart requests. Keep traffic on a verified alternative during restart."""
import fcntl
import time

from . import config, profiles, chain

FILE = "restart.json"
COOLDOWN = 60
MAX_AGE = 20


def request(slot, rail, role, directory=config.BASE, runtime=config.RUN):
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
        if role not in chain.roles(names):
            raise ValueError("Канал отсутствует в этом профиле.")
        if not any(n != names[chain.ROLES.index(role)] and state.get("latency", {}).get(n) is not None
                   for n in names):
            raise ValueError("Нет другого доступного канала. Перезапуск отменён.")
        config.save(worker / FILE, dict(role=role, time=now, generation=generation))


def take(runtime, generation, last, now):
    try:
        entry = config.read(runtime / FILE, {})
        stamp = entry.get("time", -1e9)
        if (entry.get("generation") == generation and entry.get("role") in chain.ROLES
                and type(stamp) in (float, int) and stamp > last and stamp <= now <= stamp + MAX_AGE):
            return entry["role"], stamp
    except (OSError, AttributeError, ValueError, TypeError):
        pass
    return None, last


def prepare(policy, requested, latency):
    """Prefer a tested alternative. The normal FIB check still has the final say."""
    if requested not in chain.roles(policy.names):
        return None
    index = chain.ROLES.index(requested)
    other = next((name for name in (policy.active, *policy.names)
                  if name and name != policy.names[index] and latency.get(name) is not None), None)
    if not other:
        return None
    policy.active = other
    policy.failed = 0
    policy.reset_quality()
    policy.reason = "restart"
    return policy.names[index]
