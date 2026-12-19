"""Bounded comparisons and verified single-channel imports from saved VLESS subscriptions."""
from concurrent.futures import ThreadPoolExecutor
import time

from . import chain, config, countries, profiles, routeconfig, subscriptions as feeds, versions

PAGE = 8
SHORTLIST = 3
STALE = "Профиль или подписка изменились. Обновите список и повторите проверку."
INVALID = "Проверьте параметры подписки."
UNVERIFIED = "Нет подтверждения HTTPS через VLESS. Настройки сохранены без изменений."
ASSIGN = (*chain.ROLES, "append")


def targets(directory):
    """Only export the profile revision and display fields. Never expose a link or source URL."""
    entries = {"primary": config.read(directory / "config.json", {}), **profiles.read_registry(directory)}
    result = {}
    for slot, entry in entries.items():
        if not entry.get("rail") or not entry.get("enabled", True):
            continue
        row = dict(current=chain.revision(entry), rail=entry["rail"], channels=[])
        if config.configured(entry):
            for role, server in zip(chain.ROLES, chain.servers(entry)):
                follow = entry.get("follow", {}).get(role, {})
                row["channels"].append(dict(role=role, host=server["host"], port=server["port"],
                                            source=follow.get("source"), id=follow.get("id")))
        result[slot] = row
    return result


def _snapshot(directory, name, profile, current, revision):
    if not isinstance(name, str) or not feeds.NAME.fullmatch(name) or profile not in chain.SLOTS:
        raise ValueError(INVALID)
    source = feeds._lookup(feeds._read(directory), name)
    entry, binding = feeds._profile(profile, directory)
    if chain.revision(entry) != current or chain.revision(source) != revision:
        raise ValueError(STALE)
    return entry, source, binding["wan"]


def _public(host):
    from . import routelists
    try:
        ip = routelists.resolve_public(host)
        if ip and routeconfig.public4(ip):
            return ip
    except (ValueError, OSError):
        pass
    return None


def _assigned(entry, ip):
    ips = chain.addresses(entry)
    return chain.ROLES[ips.index(ip)] if ip and ip in ips else None


def page(directory, *, profile, name, current, revision, country, offset):
    """One bounded page, derived solely from the stored feed and the selected profile."""
    if (not isinstance(country, str) or country and country not in countries.NAMES
            or type(offset) is not int or not 0 <= offset < feeds.MAX_NODES or offset % PAGE):
        raise ValueError(INVALID)
    with feeds._checking(directory):
        entry, source, wan = _snapshot(directory, name, profile, current, revision)
        keys = sorted(key for key, node in source["nodes"].items() if not country or node["country"] == country)
        if not keys or len(keys) > feeds.MAX_NODES or offset >= len(keys):
            raise ValueError("Нет узлов для сравнения. Проверьте подписку и страну.")
        selected = [(key, feeds._node(source, key)[1]) for key in keys[offset:offset + PAGE]]
        # Resolve each name once and connect once per distinct public IP/port on this page.
        # A failed bind is an error. Never retry through the default route.
        hosts = sorted({server["host"] for _, server in selected})
        with ThreadPoolExecutor(max_workers=PAGE) as pool:
            resolved = dict(zip(hosts, pool.map(_public, hosts)))
            endpoints = [(resolved[s["host"]], s["port"]) for _, s in selected]
            jobs = {(ip, port): pool.submit(feeds._connect_ms, wan, ip, port)
                    for ip, port in set(endpoints) if ip}
            try:
                delays = {key: job.result() for key, job in jobs.items()}
            except OSError:
                raise ValueError("Не удалось привязать проверку к WAN профиля.") from None
        _snapshot(directory, name, profile, current, revision)
        rows = []
        for (key, server), endpoint in zip(selected, endpoints):
            ms = delays.get(endpoint)
            if not endpoint[0]:
                status = "dns_failed"
            elif ms is None:
                status = "tcp_failed"
            elif server["security"] == "none" and server["encryption"] == "none":
                status = "unprotected"
            else:
                status = "tcp_ok"
            rows.append(dict(node=name + "/" + key, tcp_ms=ms, https_ms=None, status=status,
                             time=int(time.time()), profile=profile, assigned=_assigned(entry, endpoint[0])))
        return dict(total=len(keys), offset=offset, rows=rows)


def _select(directory, node, profile, current, revision):
    if not isinstance(node, str) or len(node) > 49:
        raise ValueError(INVALID)
    name, _, identity = node.partition("/")
    entry, source, _ = _snapshot(directory, name, profile, current, revision)
    link, server = feeds._node(source, identity)
    if server["security"] == "none" and server["encryption"] == "none":
        raise ValueError("Для этого действия нужен узел с шифрованием.")
    return name, identity, entry, source, link


def confirm(directory, *, node, profile, current, revision):
    """A fresh DNS result is pinned to both TCP and HTTPS. Only the local writer needs its IP."""
    _, _, entry, source, link = _select(directory, node, profile, current, revision)
    expected = link, entry["wan"], feeds._source_id(source)
    result = feeds.measure(node, profile, directory, pinned=True, expected=expected)
    _select(directory, node, profile, current, revision)
    if result.get("address"):
        result["assigned"] = _assigned(entry, result["address"])
    return result


def _order(row):
    return (row["https_ms"] is None, row["https_ms"] or 0,
            row["tcp_ms"] is None, row["tcp_ms"] or 0, row["node"])


def compare(name, profile="primary", country="", *, tcp_only=False, channel=None, directory=config.BASE,
            assign_best=False, follow=False):
    """CLI equivalent of the panel's incremental, cancellable comparison."""
    if (type(assign_best) is not bool or type(follow) is not bool or follow and not assign_best
            or channel is not None and channel not in ASSIGN):
        raise ValueError(INVALID)

    if assign_best and (tcp_only or channel is None):
        raise ValueError("Для --assign-best укажите --channel и оставьте проверку HTTPS включённой.")

    def usable(row):
        if row["assigned"] and channel and row["assigned"] != channel:
            return False
        if follow:
            node = source["nodes"][row["node"].split("/")[1]]
            if node["security"] not in ("tls", "reality") or not (node["country"] or feeds.country_for(node["name"])):
                return False
        return True

    source = feeds._lookup(feeds._read(directory), name)
    entry, _ = feeds._profile(profile, directory)
    if assign_best:
        if not config.configured(entry):
            raise ValueError("Сначала настройте VLESS в выбранном профиле.")
        roles = chain.roles(chain.names(profile, entry))
        if channel == "append" and len(roles) == len(chain.ROLES) or channel != "append" and channel not in roles:
            raise ValueError("В профиле нет такого канала.")
    snapshot = dict(profile=profile, current=chain.revision(entry), revision=chain.revision(source))
    rows = []
    while True:
        batch = page(directory, name=name, country=country, offset=len(rows), **snapshot)
        rows.extend(batch["rows"])
        if len(rows) == batch["total"]:
            break
    if not tcp_only:
        candidates = sorted((row for row in rows if row["status"] == "tcp_ok" and usable(row)), key=_order)
        for row in candidates[:SHORTLIST]:
            measured = confirm(directory, node=row["node"], **snapshot)
            measured.pop("address", None)
            row.update(measured)
    rows.sort(key=_order)
    recommended = next((x["node"] for x in rows if x["status"] == "ok" and usable(x)), None)
    result = dict(name=name, profile=profile, country=country, rows=rows, recommended=recommended)
    if assign_best and recommended:
        # Re-probe the winner against the same revisions. Never commit a
        # cached DNS result, an unverified TCP rank or a stale recommendation.
        result["assignment"] = assign(recommended, channel, follow=follow, directory=directory, **snapshot)
    return result


def _verified(directory, fields, verify, failure=UNVERIFIED):
    result = verify(fields) if verify else confirm(directory, **fields)
    ip = result.get("address")
    if (result.get("status") != "ok" or result.get("profile") != fields["profile"] or result.get("node") != fields["node"]
            or not isinstance(ip, str) or not routeconfig.public4(ip)
            or any(type(result.get(key)) is not int or result[key] < 1 for key in ("tcp_ms", "https_ms"))):
        raise ValueError(failure)
    return result


def pair_fields(main, backup, profile, single, follow, current, revisions):
    """Check all submitted fields before either network operation."""
    if (profile not in chain.SLOTS or type(follow) is not bool or type(single) is not bool
            or not isinstance(main, str) or not main or not isinstance(backup, str)
            or single != (backup == "") or main == backup or not isinstance(revisions, list)
            or len(revisions) != (1 if single else 2) or not isinstance(current, str)
            or not chain.HASH.fullmatch(current)):
        raise ValueError(INVALID)
    checks = []
    for node, revision in zip((main, backup), revisions):
        source, sep, identity = node.partition("/")
        if (not sep or not feeds.NAME.fullmatch(source) or not feeds.NODE.fullmatch(identity)
                or not isinstance(revision, str) or not chain.HASH.fullmatch(revision)):
            raise ValueError(INVALID)
        checks.append(dict(node=node, profile=profile, current=current, revision=revision))
    return checks


def assign_pair(main, backup, profile="primary", *, single=False, follow=False, current=None, revisions=None,
                directory=config.BASE, verify=None):
    """Probe the full selection, then write once. Two feeds may back one profile."""
    if current is None and revisions is None:
        data = feeds._read(directory)
        current = chain.revision(feeds._profile(profile, directory)[0])
        revisions = [chain.revision(feeds._lookup(data, node.partition("/")[0]))
                     for node in ((main,) if single else (main, backup))]
    checks = pair_fields(main, backup, profile, single, follow, current, revisions)
    chosen = [_select(directory, **fields) for fields in checks]
    old = chosen[0][2]
    # Do not let a single-mode import silently discard an existing backup.
    updated = dict(old, main=chosen[0][-1])
    if not single:
        updated["backup"] = chosen[1][-1]
    config.select_mode(updated, single)
    updated.setdefault("mtu", 1400)
    updated.setdefault("recover", 60)
    tracking = {k: v for k, v in old.get("follow", {}).items() if k in chain.EXTRAS}
    if follow:
        for role, (name, identity, _, source, _) in zip(config.ROLES, chosen):
            tracking[role] = feeds._tracking(name, identity, source)
    errors = ("Основной узел не прошёл проверку HTTPS. Профиль не изменён.",
              "Резервный узел не прошёл проверку HTTPS. Профиль не изменён.")
    results = [_verified(directory, fields, verify, error) for fields, error in zip(checks, errors)]
    # Validate exactly the addresses tested, even if a DNS answer just rotated.
    candidate = versions.prepare(directory, profile, old, updated, tracking,
                                 ips=[row["address"] for row in results])
    with feeds._locked(directory) as latest:
        if any(latest.get(name) != source for name, _, _, source, _ in chosen):
            raise ValueError(STALE)
        changed = versions.commit(directory, profile, old, candidate, initial=True)
    return dict(profile=profile, updated=changed, following=follow,
                https_ms={role: row["https_ms"] for role, row in zip(config.ROLES, results)})


def assign(node, role, profile="primary", *, follow=False, current=None, revision=None,
           directory=config.BASE, verify=None):
    """Test outside the locks, commit against the exact two snapshots the operator saw."""
    if (role not in ASSIGN or type(follow) is not bool or not isinstance(node, str)
            or profile not in chain.SLOTS):
        raise ValueError(INVALID)
    if current is None and revision is None:
        current = chain.revision(versions.current(directory, profile))
        revision = chain.revision(feeds._lookup(feeds._read(directory), node.partition("/")[0]))
    fields = dict(node=node, profile=profile, current=current, revision=revision)
    name, identity, old, source, link = _select(directory, **fields)
    if not config.configured(old):
        raise ValueError("Сначала настройте VLESS в выбранном профиле.")
    roles = chain.roles(chain.names(profile, old))
    if role == "append":
        if len(roles) == len(chain.ROLES):
            raise ValueError("Все дополнительные каналы заняты.")
        target = chain.ROLES[len(roles)]
    elif role not in roles:
        raise ValueError("В профиле нет такого канала.")
    else:
        target = role
    tracking = old.get("follow", {}).copy()
    tracking.pop(target, None)
    if follow:
        tracking[target] = feeds._tracking(name, identity, source)
    result = _verified(directory, fields, verify)
    ip = result["address"]
    if _assigned(old, ip) not in (None, target):
        raise ValueError("Этот IPv4 уже занят другим каналом профиля. Выберите другой узел.")
    if target in roles:
        updated = chain.with_node(old, target, link, ip)
    elif target == "backup":
        updated = dict(old, backup=link, ips=[old["ips"][0], ip])
        updated.pop("single")
    else:
        row = dict(link=link, ip=ip, mtu=config.mtu_for(old, "main"))
        updated = dict(old, standbys=[*chain.items(old), row])
    with feeds._locked(directory) as latest:
        if latest.get(name) != source:
            raise ValueError(STALE)
        changed = versions.replace(directory, profile, old, updated, tracking, ips=updated["ips"])
    return dict(profile=profile, role=target, updated=changed, following=follow,
                tcp_ms=result["tcp_ms"], https_ms=result["https_ms"])
