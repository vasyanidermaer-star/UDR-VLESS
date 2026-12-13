"""Ordered hot VLESS standbys. The first two channels keep their original role and interface names."""
import hashlib
import ipaddress
import json
import re
import time

from . import config, links, profiles

LIMIT = 6
SLOTS = ("primary", *profiles.IDS)
EXTRAS = tuple("extra" + str(i + 1) for i in range(LIMIT))
ROLES = (*config.ROLES, *EXTRAS)
EXTRA_NETWORK = config.TUN_NETWORK
HASH = re.compile("[0-9a-f]{64}")
ACTIONS = ("append", "replace", "up", "down", "remove")


def _slot(slot):
    if slot not in SLOTS:
        raise ValueError("Выберите профиль от 1 до 8 или primary.")
    return SLOTS.index(slot)


def items(cfg):
    value = cfg.get("standbys", [])
    if not isinstance(value, list) or len(value) > LIMIT:
        raise ValueError("В профиле допускается до шести дополнительных резервов.")
    for row in value:
        if (not isinstance(row, dict) or set(row) != {"link", "ip", "mtu"}
                or not isinstance(row["link"], str) or not 1 <= len(row["link"]) <= 8192
                or not isinstance(row["ip"], str)):
            raise ValueError("Проверьте параметры дополнительного резерва.")
        config.integer(row["mtu"], 1280, 1500, "MTU")
    return value


def layout(slot, cfg=None, *, count=None):
    index = _slot(slot)
    if count is None:
        count = len(items(cfg or {}))
    config.integer(count, 0, LIMIT, "Количество резервов")
    pair, addresses = profiles.layout(slot) if index else (config.NAMES, config.TUN_IP)
    if cfg and len(config.base_roles(cfg)) == 1:
        return pair[:1], {pair[0]: addresses[pair[0]]}
    extra = tuple(("vlr" + slot + "e" if index else "vlex") + str(i + 1) for i in range(count))
    more = {name: "198.18.253." + str(32 + index * LIMIT + i) for i, name in enumerate(extra)}
    return (*pair, *extra), {**addresses, **more}


def names(slot, cfg):
    return layout(slot, cfg)[0]


def roles(names):
    return ROLES[:len(names)]


def role_for(names, name):
    return ROLES[names.index(name)] if name in names else None


def device(slot, role):
    if role not in ROLES:
        raise ValueError("Неизвестный канал VLESS.")
    return layout(slot, count=LIMIT)[0][ROLES.index(role)]


def allowed(name):
    return name in config.NAMES or (isinstance(name, str) and
        bool(re.fullmatch(r"(?:vlex[1-6]|vlr[1-8](?:[mb]|e[1-6]))", name)))


def primary(name):
    return name in config.NAMES or (isinstance(name, str) and bool(re.fullmatch(r"vlex[1-6]", name)))


def link_at(cfg, role):
    if role in config.base_roles(cfg):
        return cfg[role]
    if role not in EXTRAS or EXTRAS.index(role) >= len(items(cfg)):
        raise ValueError("В профиле нет такого канала.")
    return items(cfg)[EXTRAS.index(role)]["link"]


def keep_following(previous, updated):
    """Match unchanged links, including standbys that moved to another position."""
    follow = previous.get("follow", {})
    if not follow:
        return {}
    result = {key: follow[key] for key in config.base_roles(updated)
              if key in follow and previous.get(key) == updated.get(key)}
    prior = {row["link"]: follow[key] for key, row in zip(EXTRAS, items(previous)) if key in follow}
    for key, row in zip(EXTRAS, items(updated)):
        if row["link"] in prior:
            result[key] = prior[row["link"]]
    return result


def with_node(entry, role, link, address):
    """Replace one link and its tested IP together without mutating the old snapshot."""
    link_at(entry, role)
    if role in config.ROLES:
        ips = list(entry["ips"])
        ips[config.ROLES.index(role)] = address
        return dict(entry, ips=ips, **{role: link})
    rows = items(entry).copy()
    i = EXTRAS.index(role)
    rows[i] = dict(rows[i], link=link, ip=address)
    return dict(entry, standbys=rows)


def addresses(cfg):
    return [*cfg.get("ips", []), *(row["ip"] for row in items(cfg))]


def safe(ips):
    return (len(set(ips)) == len(ips) and all(ipaddress.IPv4Address(ip) not in EXTRA_NETWORK for ip in ips))


def servers(cfg):
    return (*config.settings(cfg), *(links.parse_vless(row["link"]) for row in items(cfg)))


def validate_endpoints(cfg, ips):
    rows = items(cfg)
    if not rows:
        return
    selected = list(ips)
    if len(selected) == 2:
        selected.extend(row["ip"] for row in rows)
    if len(selected) != len(rows) + 2 or not safe(selected):
        raise ValueError("Для всех каналов профиля нужны разные IPv4 вне диапазона служебных интерфейсов.")
    for row, ip in zip(rows, selected[2:]):
        host = links.parse_vless(row["link"])["host"]
        if host.replace(".", "").isdigit() and host != ip:
            raise ValueError("IPv4 дополнительного сервера не соответствует ссылке.")
        config._validate_ip(ip)


def mtu_for(cfg, role):
    if role in config.ROLES:
        return config.mtu_for(cfg, role)
    if role not in EXTRAS or EXTRAS.index(role) >= len(items(cfg)):
        raise ValueError("В профиле нет такого канала.")
    return items(cfg)[EXTRAS.index(role)]["mtu"]


def with_mtu(cfg, role, mtu):
    mtu_for(cfg, role)
    config.integer(mtu, 1280, 1500, "MTU")
    if role in config.ROLES:
        return dict(cfg, **{"mtu_" + role: mtu})
    rows = items(cfg).copy()
    i = EXTRAS.index(role)
    rows[i] = dict(rows[i], mtu=mtu)
    return dict(cfg, standbys=rows)


def render(cfg, ips, devices):
    validate_endpoints(cfg, ips)
    if len(devices) != len(ips) or len(devices) != len(config.base_roles(cfg)) + len(items(cfg)):
        raise ValueError("Набор резервов и интерфейсов не совпадает.")
    result = config.render(dict(cfg, standbys=[]), ips[:2], devices[:2])
    for name, row, ip in zip(devices[2:], items(cfg), ips[2:]):
        result[name] = links.xray_conf(name, links.parse_vless(row["link"]), ip, row["mtu"], cfg["wan"])
    return result


def check(directory, slot, cfg):
    devices = names(slot, cfg)
    config.check(directory, render(cfg, addresses(cfg), devices), devices)


def revision(cfg):
    return hashlib.sha256(json.dumps(cfg, sort_keys=True).encode()).hexdigest()


def validate(fields):
    if not isinstance(fields, dict) or fields.get("action") not in ACTIONS:
        raise ValueError("Неизвестная операция с цепочкой.")
    action = fields["action"]
    fields_set = {"profile", "action", "current"}
    if action != "append":
        fields_set.add("role")
    if action in ("append", "replace"):
        fields_set.update(("link", "mtu"))
    if (set(fields) != fields_set or fields["profile"] not in SLOTS or
            not isinstance(fields["current"], str) or not HASH.fullmatch(fields["current"])):
        raise ValueError("Обновите список каналов.")
    if (action != "append" and fields["role"] not in EXTRAS
            and not (action == "remove" and fields["role"] == "backup")):
        raise ValueError("Выберите дополнительный резерв.")
    if action in ("append", "replace"):
        if not isinstance(fields["link"], str) or not 1 <= len(fields["link"]) <= 8192:
            raise ValueError("Вставьте ссылку VLESS.")
        config.integer(fields["mtu"], 1280, 1500, "MTU")


def edit(fields, base=config.BASE):
    from . import versions

    validate(fields)
    slot, action = fields["profile"], fields["action"]
    old = versions.current(base, slot)
    if revision(old) != fields["current"]:
        raise ValueError("Настройки изменились. Обновите список каналов.")
    rows = items(old).copy()
    if action == "remove" and fields["role"] == "backup":
        if rows or old.get("single") or not old.get("backup"):
            raise ValueError("Сначала удалите дополнительные резервы или проверьте режим профиля.")
        updated = dict(old, single=True, backup="", preferred="auto")
        updated.pop("mtu_backup", None)
        follow = old.get("follow", {})
        versions.replace(base, slot, old, updated, {"main": follow["main"]} if "main" in follow else None,
                         ips=old["ips"][:1])
        return
    if old.get("single"):
        if action != "append":
            raise ValueError("В этом профиле нет резервных каналов.")
        link = fields["link"].strip()
        updated = dict(old, backup=link, mtu_backup=fields["mtu"])
        updated.pop("single")
        ips = [old["ips"][0], config.resolve(links.parse_vless(link)["host"])]
        versions.replace(base, slot, old, updated, old.get("follow"), ips=ips)
        return
    index = len(rows) if action == "append" else EXTRAS.index(fields["role"])
    if action != "append" and index >= len(rows):
        raise ValueError("Дополнительный канал не найден.")
    if action in ("append", "replace"):
        if action == "append" and len(rows) >= LIMIT:
            raise ValueError("Все дополнительные каналы заняты.")
        link = fields["link"].strip()
        ip = config.resolve(links.parse_vless(link)["host"])
        row = dict(link=link, ip=ip, mtu=fields["mtu"])
        if action == "append":
            rows.append(row)
        else:
            rows[index] = row
    elif action == "remove":
        rows.pop(index)
    else:
        adjacent = index + (-1 if action == "up" else 1)
        if not 0 <= adjacent < len(rows):
            raise ValueError("Канал уже находится на краю списка.")
        rows[adjacent], rows[index] = rows[index], rows[adjacent]
    updated = dict(old, standbys=rows)
    if not rows:
        del updated["standbys"]
    versions.replace(base, slot, old, updated, keep_following(old, updated), ips=old["ips"])


def listing(base=config.BASE, runtime=config.RUN):
    entries = {"primary": config.read(base / "config.json", {}), **profiles.read_registry(base)}
    result = {}
    for slot, entry in sorted(entries.items()):
        if not config.configured(entry):
            continue
        path = base / ("config.json" if slot == "primary" else profiles.REGISTRY)
        directory = runtime if slot == "primary" else runtime / ("profile-" + slot)
        state = config.read(directory / "state.json", {})
        if (state.get("generation") != path.stat().st_mtime_ns or not entry.get("enabled", True)
                or not 0 <= time.monotonic() - state.get("stamp", -1e9) <= 25):
            state = {}
        devices, rows = names(slot, entry), []
        mtus = [config.mtu_for(entry, r) for r in config.ROLES] + [e["mtu"] for e in items(entry)]
        for role, name, server, mtu in zip(ROLES, devices, servers(entry), mtus):
            public = {key: server.get(key) for key in ("host", "port", "type", "security")}
            rows.append(dict(public, role=role, name=name, mtu=mtu, active=state.get("active") == name,
                             ms=state.get("latency", {}).get(name), quality=state.get("quality", {}).get(name)))
        result[slot] = dict(current=revision(entry), rail=entry["rail"], enabled=entry.get("enabled", True),
                            channels=rows)
    return result
