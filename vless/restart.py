"""One-shot restart requests. Keep traffic on a verified alternative during restart."""
import fcntl
import time

from . import config, profiles

FILE = "restart.json"
COOLDOWN = 60
MAX_AGE = 20


def request(slot, rail, role, directory=config.BASE, runtime=config.RUN):
    if role not in config.ROLES:
        raise ValueError("Выберите канал.")
    primary = slot == "primary"
    names = config.NAMES if primary else profiles.layout(slot)[0]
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
        if (state.get("generation") != generation or not 0 <= now - state.get("stamp", -1e9) <= 25
                or state.get("mtu_test")):
            raise ValueError("Дождитесь следующей проверки каналов.")
        if now - config.read(worker / FILE, {}).get("time", -1e9) < COOLDOWN:
            raise ValueError("Разрешён один перезапуск профиля в минуту.")
        other = names[1 - config.ROLES.index(role)]
        if state.get("latency", {}).get(other) is None:
            raise ValueError("Второй канал недоступен. Перезапуск отменён.")
        config.save(worker / FILE, dict(role=role, time=now, generation=generation))


def take(runtime, generation, last, now):
    try:
        entry = config.read(runtime / FILE, {})
        stamp = entry.get("time", -1e9)
        if (entry.get("generation") == generation and entry.get("role") in config.ROLES
                and stamp > last and 0 <= now - stamp <= MAX_AGE):
            return entry["role"], stamp
    except (OSError, AttributeError, ValueError, TypeError):
        pass
    return None, last


def prepare(policy, requested, latency):
    """Prefer a tested alternative. The normal FIB check still has the final say."""
    if requested not in config.ROLES:
        return None
    index = config.ROLES.index(requested)
    other = policy.names[1 - index]
    if latency.get(other) is None:
        return None
    policy.active = other
    policy.failed = 0
    policy.reset_quality()
    policy.reason = "restart"
    return policy.names[index]
