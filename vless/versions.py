"""Versioned VLESS pairs. Files and exports contain credentials, public views never do."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import time

from . import config, profiles, routeconfig, chain

FILE = "channel-history.json"
LIMIT = 10
FIELDS = ("main", "backup", "recover", "mtu", "mtu_main", "mtu_backup", "preferred",
          "latency_limit_ms", "loss_limit_pct", "standbys", "single", "min_dwell", "check_rx_min", "check_max_age")


def current(directory, slot):
    if slot == "primary":
        entry = config.read(directory / "config.json", {})
    else:
        profiles.layout(slot)
        entry = profiles.read_registry(directory).get(slot, {})
    if not config.configured(entry):
        raise ValueError("Сначала настройте VLESS в выбранном профиле.")
    return entry


def _payload(cfg):
    return {field: cfg[field] for field in FIELDS if field in cfg}


def _id(cfg):
    return hashlib.sha256(json.dumps(_payload(cfg), sort_keys=True).encode()).hexdigest()[:24]


def _bound(cfg):
    return {key: cfg.get(key) for key in ("rail", "table", "mark")}


def remember(directory, slot, before, after):
    """Call only under .config.lock immediately before committing a tested change."""
    if not config.configured(before):
        return
    from . import wan
    # Invalidate consent even if the previous pair is restored later. The
    # web panel has no CAP_NET_ADMIN. The worker withdraws the expiring lease.
    if (directory / wan.FILE).exists() and wan.signature(before) != wan.signature(after):
        wan.forget(directory, slot, before, flush=False)
    if _payload(before) == _payload(after):
        return
    versions = config.read(directory / FILE, {})
    record = {"time": int(time.time()), "binding": _bound(before), "pair": _payload(before), "adaptive": True}
    versions[slot] = [record] + [row for row in versions.get(slot, [])
                                if row["pair"] != record["pair"] or row["binding"] != record["binding"]][:LIMIT - 1]
    config.save(directory / FILE, versions)


def forget(directory, slot):
    versions = config.read(directory / FILE, {})
    if slot in versions:
        del versions[slot]
        config.save(directory / FILE, versions)


def _records(directory, slot, entry):
    yield {"time": None, "pair": _payload(entry)}
    for row in config.read(directory / FILE, {}).get(slot, [])[:LIMIT]:
        if row["binding"] == _bound(entry) and row["pair"] != _payload(entry):
            yield row


def listing(directory=config.BASE):
    result = []
    for slot in ("primary", *sorted(profiles.read_registry(directory))):
        try:
            entry = current(directory, slot)
        except ValueError:
            continue
        for row in _records(directory, slot, entry):
            pair = row["pair"]
            public = {"profile": slot, "rail": entry["rail"], "version": _id(pair), "time": row["time"]}
            for role, server in zip(config.ROLES, config.settings(pair)):
                public[role] = {k: server[k] for k in ("host", "port", "type", "security")}
            if pair.get("single"):
                public["single"] = True
            if pair.get("standbys"):
                public["standbys"] = len(chain.items(pair))
            result.append(public)
    return result


def selection(directory, slot, version):
    entry = current(directory, slot)
    for row in _records(directory, slot, entry):
        if _id(row["pair"]) == version:
            pair = _payload(row["pair"])
            # Older history did not capture adaptive checks. Keep the local
            # settings only for those entries. Missing values in new records
            # mean the original defaults and must be restored as such.
            if row["time"] is not None and not row.get("adaptive"):
                for key in ("min_dwell", "check_rx_min", "check_max_age"):
                    if key in entry and key not in pair:
                        pair[key] = entry[key]
            return entry, pair
    raise ValueError("Версия не найдена в этом профиле. Обновите список.")


def export(slot, version, path, directory=config.BASE):
    _, pair = selection(directory, slot, version)
    path = Path(path)
    try:
        fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
    except FileExistsError:
        raise ValueError("Выберите новое имя файла для экспорта.") from None
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        json.dump(pair, out, ensure_ascii=False, indent=2)
        out.flush()
        os.fsync(out.fileno())


def replace(directory, slot, old, pair, follow=None, *, ips=None, initial=False):
    """Validate first, then commit only if the profile is still the expected revision."""
    updated = prepare(directory, slot, old, pair, follow, ips=ips)
    return commit(directory, slot, old, updated, initial=initial)


def prepare(directory, slot, old, pair, follow=None, *, ips=None):
    primary = slot == "primary"
    names = config.NAMES if primary else profiles.layout(slot)[0]
    updated = {key: value for key, value in old.items() if key not in (*FIELDS, "follow")}
    updated.update(_payload(pair))
    if follow:
        updated["follow"] = follow
    config.preference(updated)
    config.latency_limit(updated)
    config.loss_limit(updated)
    config.checks(updated)
    if ips is None:
        ips = [config.link_ip(role, updated[role], server["host"], old)
               for role, server in zip(config.ROLES, config.settings(updated))]
    if follow and not all(routeconfig.public4(ip) for ip in ips):
        raise ValueError("Для автозамены нужны серверы с публичными адресами IPv4.")
    updated["ips"] = list(ips)
    if updated.get("standbys") or updated.get("single"):
        chain.check(directory, slot, updated)
    else:
        config.check(directory, config.render(updated, updated["ips"], names), names)
    return updated


def commit(directory, slot, old, updated, *, initial=False, guard=None):
    """Persist a prepared snapshot. Recheck any live proof under the write lock."""
    primary = slot == "primary"
    with (directory / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if initial and primary:
            actual = config.read(directory / "config.json", {})
        else:
            actual = current(directory, slot)
        if actual != old:
            raise ValueError("Настройки изменились параллельно. Обновите список версий.")
        if updated == old:
            return False
        registry = profiles.read_registry(directory)
        if primary and registry:
            profiles.check_primary_endpoints(updated["ips"])
        if guard:
            guard()
        remember(directory, slot, old, updated)
        if primary:
            if config.configured(old) and _payload(old) != _payload(updated):
                config.save(directory / "previous.json", dict(old, restore_roles=True))
            config.save(directory / "config.json", updated)
        else:
            registry[slot] = updated
            config.save(directory / profiles.REGISTRY, registry)
    return True


def restore(slot, version, expected, directory=config.BASE):
    old, pair = selection(directory, slot, version)
    if _id(old) != expected:
        raise ValueError("Текущая версия изменилась. Обновите список.")
    if version == expected:
        raise ValueError("Выберите предыдущую версию.")
    return replace(directory, slot, old, pair)
