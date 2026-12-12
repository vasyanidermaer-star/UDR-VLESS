"""Confirmed role swaps. Preserve a concurrent edit and never publish an untested pair."""
import hashlib
import json
import time

from . import config, pbr, profiles, versions


def revision(entry):
    return hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()


def _healthy(slot, entry, base, runtime, *, after):
    primary = slot == "primary"
    path = base / ("config.json" if primary else profiles.REGISTRY)
    names = config.NAMES if primary else profiles.layout(slot)[0]
    worker = runtime if primary else runtime / ("profile-" + slot)
    status = config.read(worker / "state.json", {})
    active = status.get("active")
    return (status.get("generation") == path.stat().st_mtime_ns and status.get("pbr_ok")
            and 0 <= time.monotonic() - status.get("stamp", -1e9) < 25
            and not status.get("mtu_test") and active in names
            and (not after or active == names[0])
            and all(status.get("latency", {}).get(name) is not None for name in names)
            and pbr.effective_route(entry, active))


def swap(slot, expected, base=config.BASE, runtime=config.RUN, timeout=40):
    old = versions.current(base, slot)
    if revision(old) != expected or not _healthy(slot, old, base, runtime, after=False):
        raise ValueError("Дождитесь проверки обоих каналов и подтвердите актуальную пару.")
    next_pair = config.reversed_roles(old)
    if not next_pair.get("follow"):
        next_pair.pop("follow", None)
    versions.replace(base, slot, old, next_pair, next_pair.get("follow"), ips=next_pair["ips"])
    deadline = time.monotonic() + timeout
    try:
        while time.monotonic() < deadline:
            if versions.current(base, slot) != next_pair:
                raise ValueError("Профиль изменён параллельно.")
            if _healthy(slot, next_pair, base, runtime, after=True):
                return
            time.sleep(1)
    except (OSError, RuntimeError, ValueError, KeyError, TypeError):
        pass
    # Compare-and-set rollback refuses to overwrite a parallel edit.
    versions.replace(base, slot, next_pair, old, old.get("follow"), ips=old["ips"])
    raise ValueError("Не удалось подтвердить новый маршрут. Возвращены прежние роли.")
