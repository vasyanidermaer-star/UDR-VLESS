"""Hot VLESS standbys. Logical roles can move between stable, profile-local TUNs."""
import hashlib
import ipaddress
import json
import re
import time

from . import config, links, profiles, nexus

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
        count = 0
    size = 1 if cfg and cfg.get("single") else len(pair) + count
    # Limit the logical slots only after applying the permutation. A server
    # promoted from extra6 can remain on its TUN even after removing a spare.
    extra = tuple(("vlr" + slot + "e" if index else "vlex") + str(i + 1) for i in range(LIMIT))
    more = {name: "198.18.253." + str(32 + index * LIMIT + i) for i, name in enumerate(extra)}
    pool = (*pair, *extra)
    devices = tuple(pool[i] for i in tun_order(cfg or {})[:size])
    return devices, {name: (addresses if name in addresses else more)[name] for name in devices}


def tun_order(cfg):
    value = cfg.get("tun_order", list(range(len(ROLES))))
    if (not isinstance(value, list) or len(value) != len(ROLES)
            or any(type(i) is not int for i in value) or sorted(value) != list(range(len(ROLES)))):
        raise ValueError("Нарушена привязка ролей к интерфейсам VLESS.")
    return value.copy()


def _set_order(entry, order):
    if order == list(range(len(ROLES))):
        entry.pop("tun_order", None)
    else:
        entry["tun_order"] = order


def names(slot, cfg, *, base=None):
    if "shared" in cfg:
        if slot not in profiles.IDS:
            raise ValueError("Основной профиль не может ссылаться на сам себя.")
        owner = config.read((base or config.BASE) / "config.json", {})
        return shared_names(cfg["shared"], owner)
    return layout(slot, cfg)[0]


def shared_names(selected, owner=None):
    """Resolve references to physical owner roles, never to another alias."""
    if (not isinstance(selected, list) or not 1 <= len(selected) <= len(ROLES)
            or any(not isinstance(role, str) or role not in ROLES for role in selected)
            or len(selected) != len(set(selected))):
        raise ValueError("Выберите неповторяющиеся каналы основного профиля в порядке приоритета.")
    if owner and "tun_order" in owner:
        pool = layout("primary", count=LIMIT)[0]
        order = tun_order(owner)
        return tuple(pool[order[ROLES.index(role)]] for role in selected)
    return tuple(device("primary", role) for role in selected)


def roles(names):
    return ROLES[:len(names)]


def role_for(names, name):
    return ROLES[names.index(name)] if name in names else None


def device(slot, role, cfg=None):
    if role not in ROLES:
        raise ValueError("Неизвестный канал VLESS.")
    if cfg:
        current = names(slot, cfg)
        if role not in roles(current):
            raise ValueError("В профиле нет такого канала.")
        return current[ROLES.index(role)]
    return layout(slot, count=LIMIT)[0][ROLES.index(role)]


def live_device(slot, role, base=None):
    base = base or config.BASE
    cfg = (config.read(base / "config.json", {}) if slot == "primary"
           else profiles.read_registry(base).get(slot, {}))
    if "shared" in cfg:
        return names(slot, cfg, base=base)[ROLES.index(role)]
    return device(slot, role, cfg)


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


def safe(ips, *, same_ip=False):
    if same_ip is True:
        if len(ips) < 2 or ips[0] != ips[1]:
            return False
        ips = ips[1:]
    return (len(set(ips)) == len(ips) and all(ipaddress.IPv4Address(ip) not in EXTRA_NETWORK for ip in ips))


def servers(cfg):
    return (*config.settings(cfg), *(links.parse_channel(row["link"]) for row in items(cfg)))


def validate_endpoints(cfg, ips):
    rows = items(cfg)
    if not rows:
        return
    selected = list(ips)
    if len(selected) == 2:
        selected.extend(row["ip"] for row in rows)
    config.check_probe_endpoints(cfg, selected)
    if len(selected) != len(rows) + 2 or not safe(selected, same_ip=cfg.get("same_ip")):
        raise ValueError("Для всех каналов профиля нужны разные IPv4 вне диапазона служебных интерфейсов.")
    for row, ip in zip(rows, selected[2:]):
        host = links.parse_channel(row["link"])["host"]
        if host.replace(".", "").isdigit() and host != ip:
            raise ValueError("IPv4 дополнительного сервера не соответствует ссылке.")
        config._validate_ip(ip)


def mtu_for(cfg, role):
    if role in config.ROLES:
        return config.mtu_for(cfg, role)
    if role not in EXTRAS or EXTRAS.index(role) >= len(items(cfg)):
        raise ValueError("В профиле нет такого канала.")
    row = items(cfg)[EXTRAS.index(role)]
    return nexus.MTU if nexus.is_link(row["link"]) else row["mtu"]


def require_variable_mtu(cfg, role):
    if nexus.is_link(cfg.get(role) if role in config.ROLES else link_at(cfg, role)):
        raise ValueError("Для Nexus CONNECT-IP используется фиксированный MTU 1280.")


def with_mtu(cfg, role, mtu):
    mtu_for(cfg, role)
    if mtu != nexus.MTU:
        require_variable_mtu(cfg, role)
    config.integer(mtu, 1280, 1500, "MTU")
    if role in config.ROLES:
        return dict(cfg, **{"mtu_" + role: mtu})
    rows = items(cfg).copy()
    i = EXTRAS.index(role)
    rows[i] = dict(rows[i], mtu=mtu)
    return dict(cfg, standbys=rows)


def exchanged(cfg, role, target):
    """Exchange two complete servers while keeping each running TUN intact."""
    if role not in ROLES or target not in ROLES or role == target:
        raise ValueError("Выберите другую роль канала.")
    # Treat a swap as an unordered pair. The higher-priority position is
    # always the destination, regardless of which button was pressed first.
    j, i = sorted((ROLES.index(role), ROLES.index(target)))
    target, role = ROLES[j], ROLES[i]
    if "shared" in cfg:
        rows = list(cfg["shared"])
        if i >= len(rows):
            raise ValueError("В профиле нет такого канала.")
        rows[i], rows[j] = rows[j], rows[i]
        return dict(cfg, shared=rows)
    if cfg.get("single") or not cfg.get("backup"):
        raise ValueError("Сначала настройте резерв VLESS.")
    left, right = link_at(cfg, role), link_at(cfg, target)
    if role in config.ROLES:
        result = config.reversed_roles(cfg)
    else:
        if cfg.get("same_ip") and target in config.ROLES:
            raise ValueError("Нельзя разделить пару VLESS с одним IPv4.")
        ips = addresses(cfg)
        result = with_node(cfg, role, right, ips[j])
        result = with_node(result, target, left, ips[i])
        result = with_mtu(result, target, mtu_for(cfg, role))
        result = with_mtu(result, role, mtu_for(cfg, target))
        if target in config.ROLES and result["mtu_" + target] == result.get("mtu", 1400):
            result.pop("mtu_" + target)
        if target == "main":
            result["preferred"] = "auto"
        if cfg.get("follow"):
            result["follow"] = {(target if k == role else role if k == target else k): rule
                                for k, rule in cfg["follow"].items()}
    order = tun_order(cfg)
    order[i], order[j] = order[j], order[i]
    _set_order(result, order)
    return result


def render(cfg, ips, devices):
    validate_endpoints(cfg, ips)
    if len(devices) != len(ips) or len(devices) != len(config.base_roles(cfg)) + len(items(cfg)):
        raise ValueError("Набор резервов и интерфейсов не совпадает.")
    result = config.render(dict(cfg, standbys=[]), ips[:2], devices[:2])
    for name, row, ip in zip(devices[2:], items(cfg), ips[2:]):
        result[name] = links.worker_conf(name, links.parse_channel(row["link"]), ip, row["mtu"], cfg["wan"])
    return result


def check(directory, slot, cfg, *, transport_store=None):
    devices = names(slot, cfg)
    options = {} if transport_store is None else {"transport_store": transport_store}
    config.check(directory, render(cfg, addresses(cfg), devices), devices, **options)


def revision(cfg):
    return hashlib.sha256(json.dumps(cfg, sort_keys=True).encode()).hexdigest()


def role_revision(entry, owner=None):
    """Bind the confirmation to the actual servers behind a shared profile."""
    if "shared" not in entry:
        return revision(entry)
    selected = entry["shared"]
    return revision([entry, shared_names(selected, owner), [link_at(owner, role) for role in selected]])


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
        updated.pop("same_ip", None)
        updated.pop("mtu_backup", None)
        first = tun_order(old)[0]
        _set_order(updated, [first, *(i for i in range(len(ROLES)) if i != first)])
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
    order = tun_order(old)
    if action == "remove":
        order.pop(index + 2)
        live = order[:2 + len(rows)]
        order = [*live, *(i for i in range(len(ROLES)) if i not in live)]
    elif action in ("up", "down"):
        i, j = index + 2, adjacent + 2
        order[i], order[j] = order[j], order[i]
    _set_order(updated, order)
    versions.replace(base, slot, old, updated, keep_following(old, updated), ips=old["ips"])


def node_id(server):
    """Opaque identity follows the server across moves, but never a replacement."""
    return revision({k: v for k, v in server.items() if k != "remark"})[:32]


def catalog(base):
    """Admin-only selectors. Never serialize a URI, credential, path or subscription."""
    primary = config.read(base / "config.json", {})
    registry = profiles.read_registry(base)
    entries = {"primary": primary, **registry}
    reserved = profiles.route_only(registry)
    result = {}
    for slot, entry in entries.items():
        if not entry.get("enabled", True) or not entry.get("rail"):
            continue
        try:
            rows = {}
            if "shared" in entry:
                servers_here = [links.parse_channel(link_at(primary, role)) for role in entry["shared"]]
            else:
                if not config.configured(entry):
                    continue
                servers_here = servers(entry)
            for role, server in zip(ROLES, servers_here):
                rows[role] = dict(host=server["host"], port=server["port"], type=server.get("type"), id=node_id(server),
                                  reserved=slot == "primary" and role in reserved)
            result[slot] = dict(current=role_revision(entry, primary), rail=entry["rail"], channels=rows,
                                shared="shared" in entry, same_ip=entry.get("same_ip") is True)
        except (TypeError, ValueError, KeyError, IndexError):
            continue
    return result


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
        mtus = [mtu_for(entry, r) for r in ROLES[:2 + len(items(entry))]]
        for role, name, server, mtu in zip(ROLES, devices, servers(entry), mtus):
            public = {key: server.get(key) for key in ("host", "port", "type", "security")}
            rows.append(dict(public, role=role, name=name, mtu=mtu, active=state.get("active") == name,
                             ms=state.get("latency", {}).get(name), quality=state.get("quality", {}).get(name)))
        result[slot] = dict(current=revision(entry), rail=entry["rail"], enabled=entry.get("enabled", True),
                            channels=rows)
    return result
