"""Early refresh for opted-in feeds and a verified trial on an idle VLESS TUN."""
import time

from . import chain, config, priority, profiles, restart, switch_trial, wan

STATUS = "subscription-status.json"
COOLDOWN = 3600
STATES = ("checking", "updated", "failed")
TRIGGERS = ("failure", "schedule", "manual")
FAULTS = {
    "tls": "Не удалось проверить TLS источника подписки. Проверьте сертификат и часы UDR.",
    "auth": "Источник подписки отказал в доступе. Проверьте ссылку и срок подписки.",
    "http": "Источник подписки вернул ошибку HTTP. Повторите запрос позже.",
    "network": "Не удалось скачать подписку по выбранному маршруту.",
    "redirect": "Подписка вернула недопустимое перенаправление.",
    "size": "Размер подписки превышает 2 МиБ.",
    "format": "Подписка не содержит поддерживаемых VLESS-ссылок.",
    "dns": "У источника подписки нет публичного IPv4.",
    "inactive": "Нет активного VLESS для загрузки подписки.",
}


def _status(directory):
    try:
        data = config.read_settings(directory / STATUS, limit=8192, default={}, error=STATUS)
        if isinstance(data, dict):
            return data
    except (OSError, ValueError, RecursionError):
        pass
    return {}


def public(directory, name, source):
    """The timestamp survives restarts. Never store or echo an exception or URL."""
    row = _status(directory).get(name)
    if (not isinstance(row, dict) or row.get("revision") != chain.revision(source)
            or row.get("state") not in STATES or row.get("trigger") not in TRIGGERS
            or type(row.get("time")) is not int or row["time"] < 0):
        return None
    result = {key: row[key] for key in ("state", "trigger", "time")}
    cause = row.get("cause")
    if row["state"] == "failed" and isinstance(cause, str) and cause in FAULTS:
        result["reason"] = FAULTS[cause]
    return result


def note(directory, name, source, trigger, state, *, error=None):
    from . import subscriptions as feeds
    with feeds._locked(directory) as data:
        if data.get(name) != source:
            return False
        if state == "checking":
            last = public(directory, name, source)
            if last:
                # A manual refresh may have started since the scheduler
                # checked the source. Never start overlapping HTTP requests.
                wait = 90 if trigger == "manual" else (COOLDOWN if source.get("refresh_on_failure") else feeds.RETRY)
                if (trigger != "manual" or last["state"] == "checking") and 0 <= time.time() - last["time"] < wait:
                    return False
        previous = _status(directory)
        rows = {key: previous[key] for key in data if key in previous}
        rows[name] = dict(time=int(time.time()), revision=chain.revision(source), trigger=trigger, state=state)
        if state == "failed" and isinstance(error, ValueError):
            for code, text in FAULTS.items():
                if str(error) == text:
                    rows[name]["cause"] = code
                    break
        config.save(directory / STATUS, rows)
        return True


def _pinned(directory, slot, entry, role):
    owner = config.read(directory / "config.json", {})
    server = chain.servers(entry)[chain.ROLES.index(role)]
    suffix = slot + ":" + entry["rail"] + ":"
    pins = {"role:" + suffix + role, "vless:" + suffix + chain.node_id(server)}
    return any(row["target"] in pins for row in owner.get("routing", {}).get("assignments", ()))


def idle(directory, runtime, slot, entry, role, *, require_failure=False, after=None):
    """A fresh protected route must use another server for the whole trial."""
    from . import roles, traffic_mode
    try:
        if (role not in chain.ROLES or "shared" in entry or not entry.get("enabled", True)
                or traffic_mode.status(runtime) or not restart.independent(slot, role, directory)
                or _pinned(directory, slot, entry, role)):
            return False
        if slot == "primary":
            profiles.require_available_role(directory, role)
        path, worker = roles._path(slot, directory), roles._worker(slot, runtime)
        generation = path.stat().st_mtime_ns
        state = config.read(worker / "state.json", {})
        now = time.monotonic()
        names = chain.names(slot, entry)
        device, active = names[chain.ROLES.index(role)], state.get("active")
        latency = state.get("latency", {})
        ms = latency.get(active)
        if (active not in names or active == device or (state.get("ipv6") or {}).get("active") == device
                or state.get("generation") != (after or generation) or not config.request_current(state.get("stamp"), now, 25)
                or state.get("mtu_test") or state.get("vision_pending") or wan.protection(state) is not True
                or type(ms) not in (int, float) or not 0 <= ms < float("inf")
                or priority.current(worker, generation, now, entry) or switch_trial.pending(worker, generation, now)
                or not after and roles.pending(worker, generation, now)):
            return False
        if require_failure and (device not in state.get("confirmed_down", ()) or device not in latency
                                or latency[device] is not None or not config.request_current(state["stamp"], now, 10)):
            return False
        return path.stat().st_mtime_ns == generation
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, RecursionError):
        return False


def affected(directory, runtime, name, source):
    from . import subscriptions as feeds
    entries = {"primary": config.read(directory / "config.json", {}), **profiles.read_registry(directory)}
    for slot, entry in entries.items():
        for role, rule in entry.get("follow", {}).items():
            if (rule.get("source") == name and feeds._source_id(source) == rule.get("feed")
                    and rule.get("id") in source["nodes"] and role in chain.ROLES
                    and idle(directory, runtime, slot, entry, role, require_failure=True)):
                original, _ = feeds.parse(chain.link_at(entry, role).encode("utf-8"))
                if rule["id"] in original:
                    return slot
    return None


def due(directory, runtime, name, source):
    from . import subscriptions as feeds
    now = time.time()
    opted = source.get("refresh_on_failure") is True
    age = now - source["updated"]
    if age < (COOLDOWN if opted else feeds.INTERVAL):
        return None
    previous = public(directory, name, source)
    if previous and 0 <= now - previous["time"] < (COOLDOWN if opted else feeds.RETRY):
        return None
    if age >= feeds.INTERVAL:
        return "schedule"
    if opted and affected(directory, runtime, name, source):
        return "failure"
    return None


def proposal(entry, request, directory):
    """Reconstruct the idle server from the protected source. The mailbox has no URI."""
    from . import subscriptions as feeds
    role, node, address = request["role"], request["node"], request["address"]
    rule = entry["follow"][role]
    source = feeds._lookup(feeds._read(directory), rule["source"])
    if (source.get("refresh_on_failure") is not True or source.get("overflow")
            or feeds._source_id(source) != rule["feed"] or rule["id"] in source["nodes"]
            or chain.revision(source) != request["revision"] or not feeds.routeconfig.public4(address)):
        raise ValueError(feeds.BAD_FORMAT)
    link, server = feeds._node(source, node)
    before = feeds.links.parse_vless(chain.link_at(entry, role))
    index = chain.ROLES.index(role)
    addresses = chain.addresses(entry)
    if (address in addresses[:index] + addresses[index + 1:]
            or server["host"].replace(".", "").isdigit() and address != server["host"]
            or not feeds.compatible(before, server) or feeds._tracking(rule["source"], node, source)["country"] != rule["country"]
            or rule["id"] not in feeds.parse(chain.link_at(entry, role).encode("utf-8"))[0]):
        raise ValueError(feeds.BAD_FORMAT)
    candidate = chain.with_node(entry, role, link, address)
    tracking = entry["follow"].copy()
    tracking[role] = dict(rule, id=node)
    return dict(candidate, follow=tracking)
