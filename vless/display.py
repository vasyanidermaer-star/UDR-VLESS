"""Public display names are independent of transport credentials and kernel names."""
import fcntl
import re
import unicodedata

from . import chain, config, profiles

INVALID = "Проверьте подписи и идентификаторы профилей."
STALE = "Состав каналов или подписи изменились. Обновите список."


def label(value):
    if (not isinstance(value, str) or len(value) > 40 or any(unicodedata.category(c)[0] == "C" for c in value)
            or any(part in value for part in ("<",">","://"))):
        raise ValueError(INVALID)
    return value.strip()


def normalize(value):
    if not isinstance(value, dict) or set(value) - set(chain.SLOTS):
        raise ValueError(INVALID)
    result, known = {}, {*chain.SLOTS, "all", "wan", "auto", "active", "main", "backup"}
    for slot, data in value.items():
        if not isinstance(data, dict) or set(data) - {"alias", "label", "channels"}:
            raise ValueError(INVALID)
        alias = label(data.get("alias", ""))
        if alias and (not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9._-]{0,39}", alias) or alias.lower() in known):
            raise ValueError("ID профиля должен быть уникальным и начинаться с латинской буквы.")
        if alias:
            known.add(alias.lower())
        names = data.get("channels", {})
        if not isinstance(names, dict) or set(names) - set(chain.ROLES):
            raise ValueError(INVALID)
        names = {role: label(name) for role, name in names.items() if label(name)}
        title = label(data.get("label",""))
        if alias or title or names:
            result[slot] = dict(alias=alias, label=title, channels=names)
    return result


def resolve(value, base=None):
    """CLI boundary. Never derive interface names, internal socket commands or files from aliases."""
    if value in (*chain.SLOTS, "all"):
        return value
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9._-]{0,39}", value):
        raise ValueError(INVALID)
    data = config.read((base or config.BASE) / "config.json", {})
    for slot, row in normalize(data.get("display", {})).items():
        if row["alias"].lower() == value.lower():
            return slot
    raise ValueError("Неизвестный профиль VLESS.")


def _labels(value, entries, *, saving=False):
    """Store owner labels by physical TUN so a live role exchange is one write."""
    result = {}
    for slot, row in normalize(value).items():
        cfg = entries.get(slot, {})
        if cfg.get("tun_order") and row["channels"]:
            logical = list(chain.ROLES)
            physical = [chain.ROLES[i] for i in chain.tun_order(cfg)]
            mapping = dict(zip(logical, physical) if saving else zip(physical, logical))
            row = dict(row, channels={mapping[k]: v for k, v in row["channels"].items()})
        result[slot] = row
    return result


def public(base):
    try:
        cfg = config.read(base / "config.json", {})
        return _labels(cfg.get("display", {}), {"primary": cfg, **profiles.read_registry(base)})
    except (OSError, ValueError, RecursionError, AttributeError):
        return {}


def _view(cfg, registry):
    entries = {"primary": cfg, **registry}
    names = _labels(cfg.get("display", {}), entries)
    roles = {slot: list(chain.roles(chain.names(slot, row))) for slot, row in entries.items()
             if row.get("main") or row.get("shared")}
    rails = {slot: row.get("rail") for slot, row in entries.items()}
    return dict(names=names, roles=roles, expected=chain.revision([names, roles, rails]))


def view(base):
    return _view(config.read(base / "config.json", {}), profiles.read_registry(base))


def update(base, slot, changes, *, expected=None):
    if (slot not in chain.SLOTS or not isinstance(changes, dict) or not changes
            or set(changes) - {"alias", "label", "channels"} or not isinstance(changes.get("channels", {}), dict)):
        raise ValueError(INVALID)
    with (base / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path = base / "config.json"
        cfg = config.read(path, {})
        registry = profiles.read_registry(base)
        current = _view(cfg, registry)
        if expected is not None and current["expected"] != expected:
            raise ValueError(STALE)
        values = changes.get("channels", {})
        if slot not in current["roles"] or set(values) - set(current["roles"][slot]):
            raise ValueError(STALE)
        old = current["names"].get(slot, {})
        record = {**old, **changes, "channels": {**old.get("channels", {}), **values}}
        names = normalize({**current["names"], slot: record})
        if names != current["names"]:
            cfg["display"] = _labels(names, {"primary": cfg, **registry}, saving=True)
            config.save(path, cfg)
        return _view(cfg, registry)
