"""Two-phase updates of managed VLESS servers and their local bindings."""
from pathlib import Path
import re
import secrets
import time

from . import chain, config, core_release, events, fleet, pbr, priority, profile_control, profiles, ssh, versions, vps, vps_release

FILE = "vps-pending.json"
ACTIONS = ("rotate", "update", "recover")
PIN = core_release.PIN
REMOTE = Path(__file__).with_name("remote.py")
WINDOW = 300
STALE = "Настройки изменились. Проверьте привязки VPS."
PENDING = "Осталась незавершённая операция VPS. Выполните vps recover для этого сервера."


def _link(entry, role):
    if role in config.ROLES:
        return entry[role]
    return chain.items(entry)[chain.EXTRAS.index(role)]["link"]


def _set(entry, role, link):
    if role in config.ROLES:
        return dict(entry, **{role: link})
    rows = list(chain.items(entry))
    index = chain.EXTRAS.index(role)
    rows[index] = dict(rows[index], link=link)
    return dict(entry, standbys=rows)


def _identity(link, spec):
    entry = dict(main=link, single=True, ips=[spec["ip"]])
    target, fingerprint = fleet.endpoint(entry, "main")
    if any(v != spec[k] for k, v in target.items()):
        raise ValueError(STALE)
    return fingerprint


def _targets(spec, base):
    result = []
    for slot, entry in fleet._sources(base).items():
        if not config.configured(entry):
            continue
        for role, address, server in zip(chain.ROLES, chain.addresses(entry), chain.servers(entry)):
            if "nexus" in server or (address, server["port"]) != (spec["ip"], spec["port"]):
                continue
            if entry.get("follow"):
                raise ValueError("Отключите автозамену из подписки для затронутого профиля.")
            link = _link(entry, role)
            _identity(link, spec)
            result.append(dict(profile=slot, role=role, old=link, wan=entry["wan"], rail=entry["rail"]))
    if not result:
        raise ValueError("У выбранного сервера нет привязанных каналов.")
    if len({_identity(item["old"], spec) for item in result}) != 1:
        raise ValueError("Для одного VPS заданы разные данные подключения.")
    return result


def pending(base=config.BASE):
    obj = config.read(base / FILE, {})
    if not obj:
        return {}
    if (not isinstance(obj, dict) or set(obj) - {"build"} != {"id", "operation", "token", "created", "targets", "new"}
            or obj["operation"] not in ("rotate", "update")
            or "build" in obj and obj["operation"] != "update"
            or not isinstance(obj["id"], str) or not re.fullmatch("vps-[0-9a-f]{12}", obj["id"])
            or not isinstance(obj["token"], str) or not re.fullmatch("[a-f0-9]{32}", obj["token"])
            or type(obj["created"]) is not int or not isinstance(obj["new"], str)
            or not isinstance(obj["targets"], list) or not 1 <= len(obj["targets"]) <= len(chain.SLOTS)):
        raise ValueError("Проверьте журнал незавершённого обслуживания VPS.")
    if "build" in obj:
        vps_release.validate(obj["build"])
    seen = set()
    for item in obj["targets"]:
        if (not isinstance(item, dict) or set(item) != {"profile", "role", "old", "wan", "rail"}
                or not all(isinstance(v, str) for v in item.values()) or item["profile"] in seen
                or item["profile"] not in chain.SLOTS or item["role"] not in chain.ROLES):
            raise ValueError("Проверьте привязки в журнале обслуживания VPS.")
        seen.add(item["profile"])
    return obj


def public(base):
    obj = pending(base)
    if not obj:
        return None
    return {key: obj[key] for key in ("id", "created", "operation")}


def _remote(spec, action, tx, expected, base):
    response = ssh.deploy(spec, base, REMOTE.read_bytes(), action=action,
                          transaction=tx, expected=expected)
    if isinstance(response, dict) and isinstance(response.get("error"), str):
        raise ValueError(vps.ERRORS.get(response["error"], "VPS не подтвердил операцию."))
    if action in ("rotate", "update"):
        data = response.get("trial") if isinstance(response, dict) else None
        if not isinstance(data, dict) or set(data) != {"uuid", "public_key", "short_id"}:
            raise ValueError("VPS не вернул проверяемые параметры подключения.")
        link = vps.make_link(spec, data)
        after = _identity(link, spec)
        if (after == expected) != (action == "update"):
            raise ValueError("VPS вернул неожиданные данные подключения.")
        return link
    data = response.get("installed") if isinstance(response, dict) else None
    if (not isinstance(data, dict) or set(data) != {"credential", "version"}
            or not isinstance(data["credential"], str) or not re.fullmatch("[a-f0-9]{64}", data["credential"])
            or not isinstance(data["version"], str) or data["version"] not in vps_release.accepted(spec)):
        raise ValueError("Не удалось сверить применённые данные VPS.")
    return data


def _current(item, base):
    slot, role = item["profile"], item["role"]
    entry = versions.current(base, slot)
    if (entry.get("rail") != item["rail"] or entry.get("wan") != item["wan"]
            or role not in chain.roles(chain.names(slot, entry)) or entry.get("follow")):
        raise ValueError(STALE)
    return entry


def _observe(item, base, runtime, *, since=0):
    entry = _current(item, base)
    slot, role = item["profile"], item["role"]
    if not entry.get("enabled", True):
        return None
    path = base / ("config.json" if slot == "primary" else profiles.REGISTRY)
    worker = runtime if slot == "primary" else runtime / ("profile-" + slot)
    state = config.read(worker / "state.json", {})
    active = state.get("active")
    names = chain.names(slot, entry)
    device = names[chain.ROLES.index(role)]
    stamp = state.get("stamp", -1e9)
    if (state.get("generation") != path.stat().st_mtime_ns or not state.get("pbr_ok")
            or not 0 <= time.monotonic() - stamp <= 25 or stamp < since
            or state.get("mtu_test") or active not in names or state.get("wan_until")
            or state.get("latency", {}).get(device) is None or state["latency"].get(active) is None
            or not pbr.effective_route(entry, active)):
        raise ValueError("Нет свежей успешной проверки канала и маршрута.")
    return state, names, device, worker


def _wait(items, base, runtime, *, since=0, avoid=False, timeout=40):
    deadline = time.monotonic() + timeout
    while True:
        try:
            for item in items:
                result = _observe(item, base, runtime, since=since)
                if avoid and result and result[0]["active"] == result[2]:
                    raise ValueError("Не удалось перевести трафик на резерв.")
            return
        except (ValueError, RuntimeError, OSError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(1)


def _divert(items, base, runtime, moved):
    # A single-channel profile necessarily pauses while the VPS restarts.
    # Multi-channel profiles must first demonstrate a working alternative.
    selected = []
    for item in items:
        result = _observe(item, base, runtime)
        if not result:
            continue
        state, names, device, worker = result
        if state.get("temporary_priority"):
            raise ValueError("Дождитесь окончания временного выбора канала.")
        if len(names) == 1:
            continue
        selected.append(item)
        if state["active"] != device:
            continue
        alternative = next((role for role, name in zip(chain.ROLES, names)
                            if name != device and state["latency"].get(name) is not None), None)
        if not alternative:
            raise ValueError("Для обслуживания активного канала нужен работающий резерв.")
        request = dict(id=item["profile"], rail=item["rail"], role=alternative, seconds=WINDOW)
        profile_control.request("priority", request, runtime=runtime, timeout=12)
        saved = config.read(worker / priority.FILENAME, {})
        if saved.get("role") != alternative:
            raise ValueError("Не удалось подтвердить временный приоритет.")
        moved.append((worker, request, saved))
    if selected:
        _wait(selected, base, runtime, avoid=True, timeout=25)


def _release(moved, runtime):
    for worker, request, saved in moved:
        try:
            if config.read(worker / priority.FILENAME, {}) == saved:
                profile_control.request("priority", dict(request, role="auto", seconds=0), runtime=runtime, timeout=8)
        except (OSError, ValueError):
            pass  # The worker also enforces expiration and a generation check.


def _change(item, spec, base, desired, candidate):
    slot, role = item["profile"], item["role"]
    _identity(item["old"], spec)
    old = _current(item, base)
    current = _link(old, role)
    if current not in (item["old"], candidate):
        raise ValueError(STALE)
    if current == desired:
        return None
    new = _set(old, role, desired)
    chain.check(base, slot, new)
    return slot, old, new


def _apply(obj, spec, base, forward, *, repair=False):
    if obj["operation"] == "update" or not obj["new"]:
        return
    _identity(obj["new"], spec)
    plan = []
    failed = False
    for item in obj["targets"]:
        try:
            desired = obj["new"] if forward else item["old"]
            update = _change(item, spec, base, desired, obj["new"])
            if update:
                plan.append(update)
        except (ValueError, RuntimeError, OSError):
            if not repair:
                raise
            failed = True
    # During recovery an unrelated concurrent edit in one profile must not
    # leave other, still-matching profiles with an invalid credential.
    for slot, old, new in plan:
        try:
            versions.replace(base, slot, old, new, ips=old["ips"])
        except (ValueError, RuntimeError, OSError):
            if not repair:
                raise
            failed = True
    if failed:
        raise ValueError(STALE)


def _probe(obj, base, new, verify=None):
    # Test the whole VLESS path directly from the UDR on each distinct WAN.
    tried = set()
    for item in obj["targets"]:
        if item["wan"] in tried:
            continue
        _current(item, base)
        tried.add(item["wan"])
        (verify or vps.verify_link)(base, obj["new"] if new else item["old"], item["wan"])


def _match(obj, spec, base, installed):
    old_id = _identity(obj["targets"][0]["old"], spec)
    new_id = _identity(obj["new"], spec) if obj["new"] else None
    if installed["credential"] not in (old_id, new_id):
        raise ValueError(STALE)
    if obj["operation"] == "update":
        applied = installed["version"] == obj.get("build", {}).get("version", PIN)
    else:
        applied = installed["credential"] == new_id
    _apply(obj, spec, base, applied, repair=True)
    return applied


def _finish(obj, base, applied):
    if pending(base) != obj:
        raise ValueError(STALE)
    if applied and "build" in obj:
        rows = fleet.records(base)
        record = fleet._get(rows, obj["id"])
        record["build"] = vps_release.validate(obj["build"])
        config.save(base / fleet.FILE, rows)
    (base / FILE).unlink()
    return dict(id=obj["id"], operation=obj["operation"], applied=applied, profiles=len(obj["targets"]))


def recover(obj, spec, base):
    if "build" in obj:
        spec = dict(spec, candidate=vps_release.validate(obj["build"]))
    old_id = _identity(obj["targets"][0]["old"], spec)
    result = _remote(spec, "cancel", obj["token"], old_id, base)
    applied = _match(obj, spec, base, result)
    return _finish(obj, base, applied)


def _same_targets(obj, spec, base, *, forward):
    actual = _targets(spec, base)
    expected = obj["targets"]
    if forward and obj["operation"] == "rotate":
        expected = [dict(row, old=obj["new"]) for row in expected]
    if actual != expected:
        raise ValueError(STALE)


def execute(fields, record, base, runtime=config.RUN, progress=lambda message: None, *, verify=None):
    """Called under both installation and fleet locks for the complete operation."""
    action = fields.get("operation")
    versioned = action == "update" and "version" in fields
    extra = {"version","sha256"} if versioned else set()
    if (action not in ACTIONS or set(fields) != {"operation", "id", "ssh_password", "confirm", *extra}
            or fields["confirm"] is not True or fields["id"] != fleet._identifier(record)):
        raise ValueError("Подтвердите обслуживание выбранного VPS.")
    if versioned:
        core_release.number(fields["version"])
        if not fleet.valid_digest(fields["sha256"]):
            raise ValueError(vps_release.INVALID)
    spec = fleet._spec(record, fields["ssh_password"])
    outstanding = pending(base)
    if action == "recover":
        if not outstanding or outstanding["id"] != fields["id"]:
            raise ValueError("Для этого VPS нет незавершённых операций.")
        return recover(outstanding, spec, base)
    if outstanding:
        raise ValueError(PENDING)
    targets = _targets(spec, base)
    expected = _identity(targets[0]["old"], spec)
    progress("Сверяю привязки и службу на VPS…")
    audit = fleet.audit(spec, base)
    if not audit["healthy"] or len(audit["bindings"]) != len(targets):
        raise ValueError("Сначала устраните замечания аудита и проверьте привязки.")
    build = None
    if versioned:
        progress("Сверяю выпуск и SHA-256 серверного Xray…")
        build = vps_release.inspect(audit, base, runtime, version=fields["version"], sha256=fields["sha256"])
        if build:
            spec["candidate"] = build
    elif action == "update" and (core_release.number(audit["version"]) >= core_release.number(PIN) or "build" in spec):
        raise ValueError(vps.ERRORS["CURRENT"])
    moved = []
    try:
        _probe({"targets": targets}, base, False, verify)
        progress("Проверяю маршруты и доступность резервов…")
        _divert(targets, base, runtime, moved)
        obj = dict(id=fields["id"], operation=action, token=secrets.token_hex(16),
                   created=int(time.time()), targets=targets, new="")
        if build:
            obj["build"] = build
        _same_targets(obj, spec, base, forward=False)
        config.save(base / FILE, obj)
        try:
            progress("Пробный запуск на VPS с автоматическим возвратом…")
            obj["new"] = _remote(spec, action, obj["token"], expected, base)
            config.save(base / FILE, obj)
            progress("Проверяю HTTPS через пробное подключение VLESS…")
            _probe(obj, base, True, verify)
            _same_targets(obj, spec, base, forward=False)
            _apply(obj, spec, base, True)
            progress("Жду свежих проб Xray и сверки маршрутов на UDR…")
            _wait(targets, base, runtime, since=time.monotonic())
            _same_targets(obj, spec, base, forward=True)
            after = _identity(obj["new"], spec)
            result = _remote(spec, "confirm", obj["token"], after, base)
            if result["credential"] != after or (action == "update" and result["version"] != (build or {}).get("version", PIN)):
                raise ValueError(STALE)
            return _finish(obj, base, True)
        except (ValueError, OSError, RuntimeError) as exc:
            progress("Сверяю результат с VPS и возвращаю согласованные настройки…")
            try:
                restored = recover(pending(base), spec, base)
            except (ValueError, OSError, RuntimeError, KeyError):
                raise ValueError(PENDING) from None
            if restored["applied"]:
                return restored  # Lost the successful confirmation over SSH.
            detail = str(exc) if isinstance(exc, ValueError) else "Проверьте доступность SSH и маршрутов."
            raise ValueError("Изменения отменены. " + detail) from None
    finally:
        _release(moved, runtime)


def reconcile(base):
    """After interrupted SSH, use verified VLESS connectivity, never a saved password."""
    with fleet.locked(base):
        obj = pending(base)
        # Allow for setup, download, the full VPS timer and service startup.
        if not obj or time.time() - obj["created"] < WINDOW + 240:
            return False
        record = fleet._get(fleet.records(base), obj["id"])
        spec = fleet._spec(record)
        if obj["operation"] == "update":
            # Credentials are unchanged. Only SSH can establish the final core version.
            return False
        for item in obj["targets"]:
            _identity(item["old"], spec)
        if obj["new"]:
            _identity(obj["new"], spec)
        try:
            _probe(obj, base, False)
            applied = False
        except (ValueError, OSError):
            if not obj["new"]:
                return False
            _probe(obj, base, True)
            applied = True
        _apply(obj, spec, base, applied, repair=True)
        _finish(obj, base, applied)
        return True


def watch(stop, base):
    while not stop.wait(60):
        if (base / FILE).exists():
            try:
                if reconcile(base):
                    events.record("monitor", "vps.recover", True, directory=base)
            except (OSError, RuntimeError, ValueError, KeyError, TypeError):
                # Defer uncertain changes until the server can be verified.
                continue
