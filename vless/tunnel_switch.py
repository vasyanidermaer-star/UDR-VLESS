"""Reviewed main and reserve assignments with an independent, fail-closed 120 second trial."""

import hmac
import secrets
import time
from contextlib import contextmanager

from . import (
    chain,
    config,
    core,
    guard_policy,
    links,
    nexus,
    pbr,
    profiles,
    versions,
    wan,
)
from . import connections as db
from . import tunnel_library as library
from . import tunnel_link as link

FILE = "tunnel-trial.json"
WAIT = "Идёт проверка туннелей. Сначала подтвердите изменения или верните прежние роли."
NOT_READY = "Дождитесь успешной проверки выбранных туннелей и защиты маршрута."
PAIR = "Выберите разные туннели для основного и резервного каналов."
PORT = "Для одного IPv4 нужны разные порты. Проверьте адреса и резервные каналы."
NEED_MAIN = "Сначала выберите основной туннель."
NO_CHANGE = "Этот туннель уже занимает выбранную роль."
RAIL = "Проверьте WAN, метку и таблицу маршрута UniFi. Временный выход в WAN должен быть выключен."
RESERVED = "Этот канал используется отдельным маршрутом. Сначала освободите его в настройках маршрутов."
UNSUPPORTED = "Сначала исправьте предупреждения, блокирующие запуск туннеля."
REVIEW = "Проверьте план ещё раз. Настройки или адреса изменились."
LIMIT = 2 * 1024 * 1024


def pending(base):
    return config.read_settings(base / FILE, limit=LIMIT, default=None, error=WAIT)


def authorize_write(base, data):
    trial = pending(base)
    if trial:
        link.require(chain.revision(data) in (trial["before"], trial["after"]), WAIT)


def _check_network(base, cfg):
    try:
        binding = pbr._validate(cfg)
        current = pbr.detect(binding["rail"])
        profiles.require_available(binding, profiles.read_registry(base))
        pbr.require_dedicated(binding)
        link.require(all(current[k] == binding[k] for k in ("rail", "table", "mark")))
        link.require(binding["wan"] in db.inventory(base)["wans"])
        link.require("primary" not in wan.records(base) and "primary" not in guard_policy.records(base))
    except (RuntimeError, ValueError, TypeError, KeyError, OSError):
        raise ValueError(RAIL) from None


def _waiting(base, runtime, trial):
    """One decision for the button and the commit. Never return raw process errors."""
    cfg = config.read(base / "config.json", {})
    if chain.revision(cfg) != trial["after"]:
        return "changed"
    state = library.status(base, runtime, cfg)
    if not state:
        return "refresh"
    if any(state.get(k) for k in ("wan_until", "connection_group", "mtu_test", "trial_device")):
        return "busy"
    if state.get("pbr_ok") is not True:
        return "route"
    if state.get("kill_switch") is not True:
        return "guard"
    names = chain.names("primary", cfg)
    active = state.get("active")
    required = set(trial["required"])
    for role, device in zip(chain.roles(names), names):
        if role not in required and device != active:
            continue
        if not state.get("pids", {}).get(device):
            return "start_" + role
        if state.get("latency", {}).get(device) is None:
            return "probe_" + role
    if active not in names:
        return "inactive"
    if not required.issubset(chain.roles(names)):
        return "changed"
    return None


def _ready(base, runtime, trial):
    return _waiting(base, runtime, trial) is None


def public(base, runtime):
    trial = pending(base)
    if not trial:
        return None
    left = max(0, min(db.TIMEOUT, int(trial["created"] + db.TIMEOUT - time.monotonic() + 0.999)))
    waiting = _waiting(base, runtime, trial) if left and not db.expired(trial) else "expired"
    return dict(
        id=trial["id"],
        remaining=0 if waiting == "expired" else left,
        roles=trial["required"],
        ready=waiting is None,
        waiting=waiting,
    )


def _choose(value, rows):
    if isinstance(value, str):
        link.require(link.ID.fullmatch(value) and value in rows, library.STALE)
        item = rows[value]
        link.require(not item["blocked"], UNSUPPORTED)
        return link.to_link(item)
    # The native pair editor may combine one saved transport and one unsaved VLESS or Nexus input.
    link.require(isinstance(value, dict) and set(value) == {"native"})
    raw = nexus.input_link(value["native"])
    if not nexus.is_link(raw):
        links.parse_vless(raw)
    return raw


def _brief(entry, role):
    if not entry.get(role):
        return None
    server = links.parse_channel(entry[role])
    return dict(type=server["type"], host=server["host"], port=server["port"], security=server["security"])


def _pair(old, roles, rows, choices):
    link.require(type(choices) is dict and choices and set(choices).issubset(config.ROLES))
    link.require(any(isinstance(v, str) for v in choices.values()))
    chosen = {}
    for role, value in choices.items():
        selected = _choose(value, rows)
        # A saved URI has its display fragment stripped. Reuse the exact running
        # channel to recognize a no-op or swap even when the URI had a label.
        original = next((key for key, uid in roles.items() if uid == value), None)
        chosen[role] = chain.link_at(old, original) if original else selected
    source = next(iter(choices))
    opposite = "main" if source == "backup" else "backup"
    swap = bool(
        old.get("backup")
        and (
            (len(chosen) == 1 and chosen[source] == old.get(opposite))
            or (len(chosen) == 2 and chosen["main"] == old["backup"] and chosen["backup"] == old["main"])
        )
    )
    if swap:
        # Keep each running tunnel and its exact TUN interface, credentials, MTU and observations.
        pair = chain.exchanged(old, "main", "backup")
        return pair, [source] if len(chosen) == 1 else list(config.ROLES), True
    if len(choices) == 1 and isinstance(choices[source], str):
        extra = next((k for k in chain.EXTRAS if roles.get(k) == choices[source]), None)
        if extra:
            pair = chain.exchanged(old, extra, source)
            return pair, [source], True
    pair = dict(old, **chosen)
    pair.setdefault("backup", "")
    link.require(pair.get("main"), NEED_MAIN)
    link.require(pair["main"] != pair["backup"], PAIR)
    changed = [key for key in config.ROLES if pair.get(key) and old.get(key) != pair.get(key)]
    link.require(changed, NO_CHANGE)
    pair.pop("single", None)
    pair.pop("same_ip", None)
    if not pair["backup"]:
        pair["single"] = True
    else:
        first, second = (links.parse_channel(pair[k]) for k in config.ROLES)
        if first["host"] == second["host"]:
            link.require(first["host"].replace(".", "").isdigit() and first["port"] != second["port"], PORT)
            pair["same_ip"] = True
    if "main" in changed:
        pair["preferred"] = "auto"
    for role in changed:
        if nexus.is_link(pair.get(role)) or nexus.is_link(old.get(role)):
            pair.pop("mtu_" + role, None)
    return pair, changed, False


def prepare(base, rev, choices):
    cfg, store, _, rows, roles = library.snapshot(base, rev)
    link.require(not pending(base), WAIT)
    link.require(not store.get("trial"), db.TRIAL)
    link.require(not any(g["enabled"] and g["tun"] == "primary" for g in store["groups"].values()), link.GROUP)
    _check_network(base, cfg)
    pair, required, swap = _pair(cfg, roles, rows, choices)
    reserved = profiles.route_only(profiles.read_registry(base))
    link.require(not any(cfg.get(k) != pair.get(k) for k in reserved), RESERVED)
    follow = pair.get("follow") if swap else chain.keep_following(cfg, pair)
    link.require(not (pair.get("same_ip") and follow), PORT)
    link.validate_usage(base, store, replacement=pair)
    servers = config.settings(pair)
    old_ips = {cfg.get(key): addr for key, addr in zip(config.ROLES, cfg.get("ips", []))}
    ips = []
    for role, server in zip(config.ROLES, servers):
        address = old_ips.get(pair[role])
        if not address:
            address = config.resolve(server["host"])
            link.address(address)
        ips.append(address)
    if len(ips) == 2 and ips[0] == ips[1]:
        link.require(pair.get("same_ip"), PORT)
    updated = versions.prepare(base, "primary", cfg, pair, follow, ips=ips)
    notes = []
    if pair.get("same_ip"):
        notes.append("same_ip")
    if swap:
        notes.append("swap")
    if not swap and cfg.get("follow") != follow and cfg.get("follow"):
        notes.append("follow")
    if cfg.get("preferred", "auto") != updated.get("preferred", "auto"):
        notes.append("auto")
    new_legacy = []
    saved = {r["id"] for r in store["items"]}
    for role in config.ROLES:
        uid = roles.get(role)
        if uid and uid not in saved and cfg.get(role) != updated.get(role):
            row = rows[uid]
            if row["type"] in ("vless", "nexus"):
                new_legacy.append(row)
        value = updated.get(role)
        if value and role in required:
            if link.is_link(value):
                row = link.fetch(value, rows)
                if row["type"] in link.WG:
                    notes.append("key")
                if row["type"] in ("http", "https") or row["config"].get("disableUDP"):
                    notes.append("tcp")
            elif nexus.is_link(value):
                notes.append("nexus")
    info = dict(
        before={r: _brief(cfg, r) for r in config.ROLES},
        after={r: _brief(updated, r) for r in config.ROLES},
        required=required,
        ips=ips,
        wan=cfg["wan"],
        warnings=sorted(set(notes)),
        timeout=db.TIMEOUT,
    )
    return cfg, updated, store, new_legacy, info


def perform(base, runtime, rev, choices, *, verify=None, review=None):
    """Prepare twice, binding the actual addresses to the administrator's reviewed plan."""
    with core._lock(base / "install.lock", False), core._lock(base / db.LOCK):
        old, updated, store, legacy, info = prepare(base, rev, choices)
        if review is None:
            return info
        link.require(review(info), REVIEW)
        for role, ip in zip(config.ROLES, updated["ips"]):
            if (
                nexus.is_link(updated[role])
                and role in info["required"]
                and updated[role] not in (old.get("main"), old.get("backup"))
            ):
                verify(base, updated[role], updated["wan"], ip)
        if legacy:
            merged, _ = db.merged(store, legacy, flat=True)
            if merged != store:
                db._write(base, merged)
        plan = dict(
            schema=1,
            before=chain.revision(old),
            after=chain.revision(updated),
            restore=old,
            boot=db.boot(),
            required=info["required"],
            id=secrets.token_hex(16),
        )

        @contextmanager
        def arm():
            plan["created"] = time.monotonic()
            config.save(base / FILE, plan)
            try:
                yield
            except Exception:
                if config.read(base / "config.json", {}) == old:
                    (base / FILE).unlink(missing_ok=True)
                raise

        def guard():
            link.require(not pending(base), WAIT)
            _check_network(base, updated)
            link.validate_usage(base, store, replacement=updated)

        committed = versions.commit(
            base, "primary", old, updated, initial=not config.configured(old), guard=guard, preserve=arm()
        )
        link.require(committed, NO_CHANGE)
        return dict(trial=public(base, runtime))


def _restore(base, plan):
    current = chain.revision(config.read(base / "config.json", {}))
    if current == plan["after"]:
        link.require(chain.revision(plan["restore"]) == plan["before"], WAIT)
        config.save(base / "config.json", plan["restore"])
    else:
        link.require(current == plan["before"], WAIT)
    (base / FILE).unlink(missing_ok=True)


def finish(base, runtime, nonce, accept):
    with core._lock(base / "install.lock", False), core._lock(base / ".config.lock"):
        trial = pending(base)
        link.require(trial and isinstance(nonce, str) and hmac.compare_digest(nonce, trial["id"]), library.STALE)
        if not accept or db.expired(trial):
            _restore(base, trial)
            return dict(confirmed=False)
        _check_network(base, config.read(base / "config.json", {}))
        link.require(_ready(base, runtime, trial), NOT_READY)
        if db.expired(trial):
            _restore(base, trial)
            return dict(confirmed=False)
        (base / FILE).unlink()
        return dict(confirmed=True)


def watchdog(base):
    if not (base / FILE).is_file():
        return False
    if not db.expired(pending(base)):
        return False
    with core._lock(base / ".config.lock"):
        plan = pending(base)
        if plan and db.expired(plan):
            _restore(base, plan)
            return True
    return False
