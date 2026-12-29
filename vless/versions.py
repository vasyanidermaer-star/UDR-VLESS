"""Versioned VLESS pairs. Files and exports contain credentials, public views never do."""
from contextlib import nullcontext
import fcntl
import hashlib
import json
import os
from pathlib import Path
import time

from . import config, profiles, routeconfig, chain, links

FILE = "channel-history.json"
LIMIT = 15
OLDER = "_older_channels"
FIELDS = ("main", "backup", "recover", "mtu", "mtu_main", "mtu_backup", "preferred", "same_ip",
          "latency_limit_ms", "loss_limit_pct", "standbys", "single", "tun_order", "min_dwell", "check_rx_min", "check_max_age",
          *config.ADVANCED_CHECKS)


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


def _roles(entry):
    return (*config.base_roles(entry), *chain.EXTRAS[:len(chain.items(entry))])


def _channel(pair, role, stamp):
    return {"role": role, "time": stamp, "link": chain.link_at(pair, role), "mtu": chain.mtu_for(pair, role)}


def _channel_id(row):
    data = [row["role"], row["link"], row["mtu"]]
    return "channel-" + hashlib.sha256(json.dumps(data).encode()).hexdigest()[:24]


def _timeline(history, slot, entry):
    """Deduplicate by channel contents, independently of other links or profile tuning."""
    binding = _bound(entry)
    seen = {role: set() for role in _roles(entry)}

    def candidates():
        for role in seen:
            yield _channel(entry, role, None), False
        # During remember() one additional full record is about to be retired.
        for index, row in enumerate(history.get(slot, [])[:LIMIT + 1]):
            if row["binding"] == binding:
                for role in _roles(row["pair"]):
                    if role in seen:
                        yield _channel(row["pair"], role, row["time"]), index >= LIMIT
        older = history.get(OLDER, {}).get(slot, {})
        if older.get("binding") == binding:
            for row in older["channels"]:
                if row["role"] in seen:
                    yield row, True

    for row, overflow in candidates():
        keys = seen[row["role"]]
        key = (row["link"], row["mtu"])
        if len(keys) <= LIMIT and key not in keys:
            keys.add(key)
            yield row, overflow


def remember(directory, slot, before, after):
    """Call only under .config.lock immediately before committing a tested change."""
    if not config.configured(before):
        return
    from . import wan
    # Invalidate consent even if the previous pair is restored later. The
    # web panel has no CAP_NET_ADMIN. The worker withdraws the expiring lease.
    if (directory / wan.FILE).exists() or (directory / wan.GUARDS).exists():
        changed = wan.signature(before) != wan.signature(after)
        if changed:
            wan.forget(directory, slot, before, flush=False)
        if slot == "primary" and (changed or before.get("main") != after.get("main")):
            wan.forget_shared(directory)
    if _payload(before) == _payload(after):
        return
    versions = config.read(directory / FILE, {})
    record = {"time": int(time.time()), "binding": _bound(before), "pair": _payload(before), "adaptive": True}
    versions[slot] = [record] + [row for row in versions.get(slot, [])
                                if row["pair"] != record["pair"] or row["binding"] != record["binding"]][:LIMIT]
    # Keep only the missing channel contents, never additional full copies of
    # unrelated credentials. Existing files need no conversion on upgrade.
    older = [row for row, overflow in _timeline(versions, slot, after) if overflow]
    versions[slot] = versions[slot][:LIMIT]
    if older:
        versions.setdefault(OLDER, {})[slot] = {"binding": _bound(after), "channels": older}
    elif OLDER in versions:
        versions[OLDER].pop(slot, None)
        if not versions[OLDER]:
            del versions[OLDER]
    config.save(directory / FILE, versions)


def forget(directory, slot):
    versions = config.read(directory / FILE, {})
    if slot in versions or slot in versions.get(OLDER, {}):
        versions.pop(slot, None)
        versions.get(OLDER, {}).pop(slot, None)
        if not versions.get(OLDER):
            versions.pop(OLDER, None)
        config.save(directory / FILE, versions)


def _records(history, slot, entry):
    yield {"time": None, "pair": _payload(entry)}
    for row in history.get(slot, [])[:LIMIT]:
        if row["binding"] == _bound(entry) and row["pair"] != _payload(entry):
            yield row


def catalog(directory=config.BASE):
    result, channels = [], []
    history = config.read(directory / FILE, {})
    for slot in ("primary", *sorted(profiles.read_registry(directory))):
        try:
            entry = current(directory, slot)
        except ValueError:
            continue
        for row in _records(history, slot, entry):
            pair = row["pair"]
            public = {"profile": slot, "rail": entry["rail"], "version": _id(pair), "time": row["time"]}
            for role, server in zip(config.ROLES, config.settings(pair)):
                public[role] = {k: server[k] for k in ("host", "port", "type", "security")}
            if pair.get("single"):
                public["single"] = True
            if pair.get("same_ip"):
                public["same_ip"] = True
            if pair.get("standbys"):
                public["standbys"] = len(chain.items(pair))
            result.append(public)
        for row, _ in _timeline(history, slot, entry):
            server = links.parse_channel(row["link"])
            public = {k: server[k] for k in ("host", "port", "type", "security")}
            version = _id(entry) if row["time"] is None else _channel_id(row)
            channels.append(dict(public, profile=slot, rail=entry["rail"], version=version,
                                 time=row["time"], role=row["role"], mtu=row["mtu"]))
    return {"versions": result, "channels": channels}


def listing(directory=config.BASE, role=None):
    data = catalog(directory)
    if role is None:
        return data["versions"]
    if role not in chain.ROLES:
        raise ValueError("Неизвестный канал VLESS.")
    return [row for row in data["channels"] if row["role"] == role]


def selection(directory, slot, version):
    entry = current(directory, slot)
    for row in _records(config.read(directory / FILE, {}), slot, entry):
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
    names = chain.names(slot, updated)
    if updated.get("standbys") or updated.get("single"):
        chain.check(directory, slot, updated)
    else:
        config.check(directory, config.render(updated, updated["ips"], names), names)
    return updated


def commit(directory, slot, old, updated, *, initial=False, guard=None, preserve=None):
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
            reserved = profiles.route_only(registry)
            if config.preference(updated) in reserved:
                raise ValueError(profiles.RESERVED)
            if reserved and config.configured(old):
                # Deleting or moving an earlier standby also moves later
                # slots. Check the actual TUN mapping under the write lock.
                before = dict(zip(chain.ROLES, chain.names(slot, old)))
                after = dict(zip(chain.ROLES, chain.names(slot, updated)))
                if any(role in before and before[role] != after.get(role) for role in reserved):
                    raise ValueError(profiles.RESERVED)
        if guard:
            guard()
        remember(directory, slot, old, updated)
        if primary:
            if config.configured(old) and _payload(old) != _payload(updated):
                config.save(directory / "previous.json", dict(old, restore_roles=True))
            path, data = directory / "config.json", updated
        else:
            registry[slot] = updated
            path, data = directory / profiles.REGISTRY, registry
        with preserve if preserve is not None else nullcontext():
            config.save(path, data)
    return True


def _one_role(old, channel, role):
    """Keep live addresses and settings for every untouched role."""
    pair, ips = _payload(old), list(old.get("ips", []))
    if len(ips) != len(config.base_roles(old)):
        raise ValueError("Не удалось проверить сохранённые адреса профиля.")
    if role in config.ROLES:
        pair[role] = channel["link"]
        pair["mtu_" + role] = channel["mtu"]
        host = links.parse_channel(pair[role])["host"]
        ips[config.ROLES.index(role)] = config.link_ip(role, pair[role], host, old)
        if ips[0] != ips[-1]:
            pair.pop("same_ip", None)
    else:
        index = chain.EXTRAS.index(role)
        rows = list(chain.items(old))
        value = {"link": channel["link"], "mtu": channel["mtu"]}
        value["ip"] = config.resolve(links.parse_channel(value["link"])["host"])
        rows[index] = value
        pair["standbys"] = rows
    follow = {key: value for key, value in old.get("follow", {}).items() if key != role}
    return pair, ips, follow


def restore(slot, version, expected, directory=config.BASE, *, role=None):
    if isinstance(version, str) and version.startswith("channel-"):
        old = current(directory, slot)
        rows = _timeline(config.read(directory / FILE, {}), slot, old)
        channel = next((row for row, _ in rows if row["role"] == role
                        and row["time"] is not None and _channel_id(row) == version), None)
        if channel is None:
            raise ValueError("Версия не найдена в этом профиле. Обновите список.")
    else:
        old, pair = selection(directory, slot, version)
        if role is not None:
            if not isinstance(role, str) or role not in _roles(old) or role not in _roles(pair):
                raise ValueError("Канал должен присутствовать в обеих версиях.")
            channel = _channel(pair, role, None)
    if _id(old) != expected:
        raise ValueError("Текущая версия изменилась. Обновите список.")
    if version == expected:
        raise ValueError("Выберите предыдущую версию.")
    if role is not None:
        pair, ips, follow = _one_role(old, channel, role)
        return replace(directory, slot, old, pair, follow, ips=ips)
    return replace(directory, slot, old, pair)
