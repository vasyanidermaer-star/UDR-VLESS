"""Local configuration. Write both URLs atomically after testing both clients."""
import fcntl
import hashlib
import ipaddress
import json
import os
import socket
import stat
import subprocess
import tempfile
import time
from pathlib import Path

from .links import parse_pair, parse_channel, worker_conf
from . import dnswire, routeconfig, nexus

BASE = Path("/data/udr-vless")
RUN = Path("/run/udr-vless")
BACKUP_SCHEDULE = "backup-schedule.json"
BACKUP_REMOTE = "backup-remote.json"
BACKUP_SFTP_KEY = "backup_ed25519"
NAMES = ("vlmain", "vlbackup")
ROLES = ("main", "backup")
TUN_IP = {"vlmain": "198.18.253.1", "vlbackup": "198.18.253.2"}
TUN_NETWORK = ipaddress.IPv4Network("198.18.253.0/25")
ROLE_SETTINGS = ("mtu_main", "mtu_backup", "preferred", "standbys", "single", "same_ip", "tun_order")
MAX_LATENCY_MS = 2000


def request_current(created, now, lifetime):
    """Use the same exclusive monotonic deadline at both ends of a local request."""
    # Subtracting fractional uptime from its deadline can round below lifetime.
    return type(created) in (float, int) and 0 <= created <= now < created + lifetime


def read(path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        if default is not None:
            return default
        raise


def read_settings(path, *, limit, default, error):
    """Read one bounded object from the same inode we validate, even during an atomic update."""
    def opener(name, flags):
        return os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK)

    try:
        with open(path, "rb", opener=opener) as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
                raise ValueError(error)
            raw = stream.read(limit + 1)
            if len(raw) != info.st_size:
                raise ValueError(error)
        value = json.loads(raw.decode("utf-8"))
    except FileNotFoundError:
        return default
    except (OSError, ValueError, RecursionError):
        raise ValueError(error) from None
    if not isinstance(value, dict):
        raise ValueError(error)
    return value


def _advance_generation(path, fd):
    """Workers key their snapshots by mtime_ns. Atomic renames can share a kernel clock tick."""
    try:
        previous = path.lstat().st_mtime_ns
    except FileNotFoundError:
        return
    current = os.fstat(fd)
    if current.st_mtime_ns > previous:
        return
    for step in (1, 1_000_000_000):
        os.utime(fd, ns=(current.st_atime_ns, previous + step))
        if os.fstat(fd).st_mtime_ns > previous:
            return
    raise OSError("Не удалось обновить номер версии настроек.")


def save(path, data):
    if path.name == "config.json" and (path.parent / "tunnel-trial.json").is_file():
        from . import tunnel_switch
        tunnel_switch.authorize_write(path.parent, data)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.flush()
            if path.name in ("config.json", "profiles.json"):
                _advance_generation(path, f.fileno())
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


class _DNSUnavailable(ValueError):
    """Only a resolver outage permits reuse of a previously checked address."""


def _validate_ip(value):
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        raise ValueError("Недопустимый IPv4 сервера.") from None
    if (str(ip) != value or ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local
            or ip.is_reserved or ip in TUN_NETWORK):
        raise ValueError("Недопустимый IPv4 сервера.")
    return str(ip)


def resolve(host):
    if host.replace(".", "").isdigit():
        return _validate_ip(host)
    try:
        value = socket.gethostbyname(host)
    except OSError as exc:
        # A negative DNS response (e.g. NXDOMAIN) is not a temporary outage.
        if isinstance(exc, socket.gaierror) and exc.errno not in (socket.EAI_AGAIN, socket.EAI_SYSTEM):
            raise ValueError("Не удалось получить IPv4 сервера. Проверьте адрес и DNS.") from None
        raise _DNSUnavailable("DNS недоступен. Не удалось получить IPv4 сервера.") from None
    except ValueError:
        raise ValueError("Недопустимое имя сервера.") from None
    return _validate_ip(value)


def link_ip(role, link, host, snapshot):
    """Resolve first. Only the matching URL and role may reuse a snapshot address."""
    try:
        return resolve(host)
    except _DNSUnavailable:
        ips = snapshot.get("ips")
        if (snapshot.get(role) != link or role not in base_roles(snapshot) or not isinstance(ips, list)
                or len(ips) != len(base_roles(snapshot))):
            raise
        return _validate_ip(ips[ROLES.index(role)])


def base_roles(cfg):
    """Single mode is explicit. Never infer it from a missing or malformed backup."""
    single = cfg.get("single", False)
    if "same_ip" in cfg and (cfg["same_ip"] is not True or single):
        raise ValueError("Для одного IPv4 нужны два канала VLESS с разными портами.")
    if type(single) is not bool or single and (cfg.get("backup") or cfg.get("standbys")):
        raise ValueError("Одиночный профиль не должен содержать резервные каналы.")
    return ROLES[:1] if single else ROLES


def configured(cfg):
    return bool(cfg and all(cfg.get(key) for key in base_roles(cfg)))


def select_mode(cfg, single=False):
    if type(single) is not bool:
        raise ValueError("Укажите режим профиля.")
    if single:
        if cfg.get("backup") or cfg.get("standbys"):
            raise ValueError("Для отключения имеющегося резерва используйте редактор каналов.")
        if not cfg.get("main"):
            raise ValueError("Укажите основной канал VLESS.")
        cfg["single"] = True
    elif cfg.get("backup"):
        cfg.pop("single", None)
    base_roles(cfg)
    preference(cfg)


def select_address_mode(cfg, same_ip, changing):
    """Only direct operator edits can grant this exception. A new pair never inherits it."""
    if type(same_ip) is not bool or same_ip and (cfg.get("single") or not changing):
        raise ValueError("Подтвердите два разных порта одного сервера при вводе ссылок VLESS.")
    if changing:
        if same_ip:
            cfg["same_ip"] = True
        else:
            cfg.pop("same_ip", None)


def settings(cfg):
    if len(base_roles(cfg)) == 1:
        return (parse_channel(cfg.get("main", "")),)
    if cfg.get("same_ip") is True:
        return parse_pair(cfg["main"], cfg["backup"], same_ip=True)
    return parse_pair(cfg["main"], cfg["backup"])


def integer(value, low, high, label):
    if type(value) is not int or not low <= value <= high:
        raise ValueError("%s: целое число от %d до %d." % (label, low, high))
    return value


def mtu_for(cfg, role):
    if role not in ROLES:
        raise ValueError("Неизвестный канал.")
    mtu = integer(cfg.get("mtu_" + role, cfg.get("mtu", 1400)), 1280, 1500, "MTU")
    return nexus.MTU if nexus.is_link(cfg.get(role)) else mtu


def preference(cfg):
    value = cfg.get("preferred", "auto")
    if value not in ("auto", *base_roles(cfg)):
        raise ValueError("Режим: auto, main или backup.")
    return value


ADVANCED_CHECKS = {
    # minimum, maximum, previous behaviour, compatibility preset
    "network_interval": (0, 600, 0, 30), "network_samples": (3, 10, 5, 3),
    "network_bad": (1, 10, 3, 3), "network_loss": (0, 100, 40, 40),
    "network_ms": (0, MAX_LATENCY_MS, 0, 0),
    "retry_after": (0, 3600, 0, 120), "retry_every": (5, 300, 30, 30),
    "retry_late_after": (60, 86400, 600, 600), "retry_late_every": (5, 600, 60, 60),
    "doh_check": (0, 1, 0, 1), "check_target": (0, 5, 0, 4),
}
CHECK_BOUNDS = {"recover": (0, 86400), "min_dwell": (0, 3600),
                "check_rx_min": (0, 1073741824), "check_max_age": (10, 3600),
                **{k: row[:2] for k, row in ADVANCED_CHECKS.items()}}
CHECK_DEFAULTS = dict(recover=60, min_dwell=0, check_rx_min=0, check_max_age=60,
                      **{k: row[2] for k, row in ADVANCED_CHECKS.items()})
COMPAT_CHECKS = dict(recover=600, min_dwell=120, check_rx_min=65536, check_max_age=60,
                     **{k: row[3] for k, row in ADVANCED_CHECKS.items()})


def probe_addresses(values):
    """Keep the per-pass timeout bounded. No host lookup, path, port or proxy input."""
    error = "Укажите от одного до трёх разных публичных адресов IPv4 для проверки HTTPS."
    if not isinstance(values, list) or not 1 <= len(values) <= 3:
        raise ValueError(error)
    result = []
    for value in values:
        try:
            if not isinstance(value, str) or not routeconfig.public4(value) or value in result:
                raise ValueError
            result.append(str(ipaddress.IPv4Address(value)))
        except ValueError:
            raise ValueError(error) from None
    return tuple(result)


def check_probe_endpoints(cfg, ips):
    """Keep the active custom HTTPS destinations separate from the VLESS entry points."""
    if "compat_targets" in cfg:
        targets = probe_addresses(cfg["compat_targets"])
        if cfg.get("check_target") == 4 and not set(targets).isdisjoint(ips):
            raise ValueError("Используйте адреса проверки за пределами серверов этого профиля.")


def checks(cfg, *, partial=False):
    if "compat_targets" in cfg:
        from . import chain
        check_probe_endpoints(cfg, chain.addresses(cfg))
    values = {key: integer(cfg.get(key, CHECK_DEFAULTS[key]), lo, hi, key)
              for key, (lo, hi) in CHECK_BOUNDS.items()}
    if 0 < values["check_rx_min"] < 16384:
        raise ValueError("Для учёта трафика укажите от 16384 байт или 0 для отключения.")
    if 0 < values["network_interval"] < 15:
        raise ValueError("Укажите 0 или период серии от 15 секунд.")
    if ((not partial or {"retry_after", "retry_late_after"} <= cfg.keys())
            and values["retry_after"] and values["retry_after"] >= values["retry_late_after"]):
        raise ValueError("Второй порог ожидания должен быть больше первого.")
    return values


def loss_limit(cfg):
    return integer(cfg.get("loss_limit_pct", 0), 0, 100, "Порог неудачных проб HTTPS, %")


def latency_limit(cfg):
    return integer(cfg.get("latency_limit_ms", 0), 0, MAX_LATENCY_MS, "Порог задержки, мс")


def render(cfg, ips, names=NAMES):
    roles = base_roles(cfg)
    if not isinstance(ips, (list, tuple)) or len(ips) != len(roles):
        raise ValueError("Требуется по одному IPv4 на настроенный канал VLESS.")
    if len(ips) == 2 and ips[0] == ips[1] and cfg.get("same_ip") is not True:
        raise ValueError("У серверов совпадает IPv4. Укажите два разных сервера.")
    check_probe_endpoints(cfg, ips)
    if cfg.get("standbys"):
        from . import chain
        chain.validate_endpoints(cfg, ips)
    configs = {}
    for role, name, server, ip in zip(roles, names, settings(cfg), ips):
        # The link parser accepts only canonical IPv4 or a non-numeric DNS name.
        if server["host"].replace(".", "").isdigit() and server["host"] != ip:
            raise ValueError("IPv4 сервера не соответствует ссылке.")
        address = _validate_ip(ip)
        configs[name] = worker_conf(name, server, address, mtu_for(cfg, role), cfg["wan"])
    return configs


def check(directory, configs, names=NAMES, *, transport_store=None):
    # A mixed VPS plan preflights only the manually supplied or retained channel.
    if not configs or set(configs) - set(names):
        raise ValueError("Некорректный набор конфигураций Xray.")
    # The files are never passed as strings on the command line. Suppress
    # Xray diagnostics, which can quote invalid tokens or parts of the URI.
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        for name in configs:
            path = Path(tmp) / (name + ".json")
            value = configs[name]
            if "transport" in value:
                from . import tunnel_link
                value = tunnel_link.validate(directory, value, store=transport_store)
            save(path, value)
            if "nexus" in configs[name]:
                nexus.invoke(directory, path)
                continue
            try:
                result = subprocess.run([str(directory / "xray"), "run", "-test", "-c", str(path)],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=12)
            except (OSError, subprocess.TimeoutExpired):
                raise ValueError("Не удалось запустить проверку Xray.") from None
            if result.returncode:
                which = "основного" if name == names[0] else "резервного"
                raise ValueError("Xray отклонил параметры %s сервера." % which)


def reversed_roles(cfg):
    ips = cfg.get("ips")
    if not cfg.get("main") or not cfg.get("backup") or not isinstance(ips, list) or len(ips) != 2:
        raise ValueError("Сначала настройте оба туннеля.")
    swapped = dict(cfg, main=cfg["backup"], backup=cfg["main"], ips=ips[::-1], preferred="auto")
    if cfg.get("follow"):
        swapped["follow"] = {role: rule for role, rule in cfg["follow"].items() if role not in ROLES}
        swapped["follow"].update({role: cfg["follow"][other] for role, other in zip(ROLES, reversed(ROLES))
                                  if other in cfg["follow"]})
    for role, other in (("mtu_main", "mtu_backup"), ("mtu_backup", "mtu_main")):
        if other in cfg:
            swapped[role] = cfg[other]
        else:
            swapped.pop(role, None)
    return swapped


def swap_roles(directory=None, *, runtime=None, expected=None, rail=None):
    from . import roles, versions

    directory = BASE if directory is None else directory
    runtime = RUN if runtime is None else runtime
    entry = versions.current(directory, "primary")
    if rail is not None and entry.get("rail") != rail:
        raise ValueError(roles.CHANGED)
    roles.swap("primary", roles.revision(entry) if expected is None else expected, directory, runtime)


def update(main="", backup="", *, route=None, recover=None, mtu=None, mtu_main=None,
           mtu_backup=None, preferred=None, latency_limit_ms=None, loss_limit_pct=None, rollback=False,
           directory=BASE, expected=None, planned_ips=None, follow=None, single=False, same_ip=False,
           min_dwell=None, check_rx_min=None, check_max_age=None, verify_nexus=None, **advanced):
    from . import versions
    from .profiles import check_primary_endpoints, read_registry, require_available, route_only, RESERVED

    if set(advanced) - ADVANCED_CHECKS.keys():
        raise ValueError("Проверьте параметры контроля каналов.")
    advanced = {k: v for k, v in advanced.items() if v is not None}

    target = directory / "config.json"
    previous = directory / "previous.json"
    with (directory / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        old = read(target, {})
        registry = read_registry(directory)
        if expected is not None and old != expected:
            raise ValueError("Конфигурация UDR изменилась во время установки. Проверьте её и повторите настройку VPS.")
        cfg = old.copy()
        if route is not None:
            require_available(route, registry)
            cfg.update(route)
        if not cfg.get("rail"):
            raise ValueError("Сначала выберите отдельный профиль PBR в мастере установки.")
        cfg["recover"] = integer(recover if recover is not None else cfg.get("recover", 60),
                                 0, 86400, "Время возврата")
        for key, value in (("min_dwell", min_dwell), ("check_rx_min", check_rx_min), ("check_max_age", check_max_age)):
            if value is not None:
                cfg[key] = value
        cfg.update(advanced)
        checks(cfg)
        if mtu is not None and (mtu_main is not None or mtu_backup is not None):
            raise ValueError("Выберите общий или индивидуальный MTU.")
        cfg["mtu"] = integer(mtu if mtu is not None else cfg.get("mtu", 1400), 1280, 1500, "MTU")
        if mtu is not None:
            for role in ROLES:
                cfg.pop("mtu_" + role, None)
        for role, value in zip(ROLES, (mtu_main, mtu_backup)):
            if value is not None:
                cfg["mtu_" + role] = integer(value, 1280, 1500, "MTU " + role)
            mtu_for(cfg, role)
        if preferred is not None:
            cfg["preferred"] = preferred
        preference(cfg)
        if latency_limit_ms is not None:
            cfg["latency_limit_ms"] = latency_limit_ms
        if loss_limit_pct is not None:
            cfg["loss_limit_pct"] = loss_limit_pct
        latency_limit(cfg)
        loss_limit(cfg)
        tuning = bool(advanced) or any(v is not None for v in (recover, mtu, mtu_main, mtu_backup, preferred,
                                              latency_limit_ms, loss_limit_pct, min_dwell, check_rx_min, check_max_age))
        snapshot = old
        restore_roles = False
        if rollback:
            if single or same_ip:
                raise ValueError("Для отката используется сохранённый режим каналов.")
            snapshot = read(previous, {})
            if not isinstance(snapshot, dict) or not all(
                    isinstance(snapshot.get(k), str) and snapshot[k].strip() for k in base_roles(snapshot)):
                raise ValueError("Нет предыдущей пары серверов.")
            main, backup = snapshot["main"], snapshot.get("backup", "")
            cfg["backup"] = backup
            single = snapshot.get("single", False)
            same_ip = snapshot.get("same_ip", False)
            restore_roles = snapshot.get("restore_roles") is True
            if restore_roles:
                for key in ROLE_SETTINGS:
                    if key in snapshot:
                        cfg[key] = snapshot[key]
                    else:
                        cfg.pop(key, None)
                preference(cfg)
        cfg.update(main=main.strip() or cfg.get("main", ""), backup=backup.strip() or cfg.get("backup", ""))
        for role, value in zip(ROLES, (mtu_main, mtu_backup)):
            if nexus.is_link(cfg.get(role)) and value is not None and value != nexus.MTU:
                raise ValueError("Для Nexus CONNECT-IP используется фиксированный MTU 1280.")
        select_mode(cfg, single)
        select_address_mode(cfg, same_ip, bool(main or backup or rollback))
        if preference(cfg) in route_only(registry):
            raise ValueError(RESERVED)
        if same_ip and (follow or planned_ips is not None):
            raise ValueError("Режим одного IPv4 доступен только для ручных ссылок VLESS.")
        if cfg["main"] or cfg["backup"] or (route is None and (not tuning or main or backup or rollback)):
            servers = settings(cfg)
            if planned_ips is not None:
                # Commit exactly the addresses preflighted before SSH, under the
                # same optimistic lock. DNS may have changed during deployment.
                if expected is None or rollback:
                    raise ValueError("Не удалось подтвердить план установки VPS.")
                ips = list(planned_ips)
            elif tuning and route is None and not rollback and all(cfg[k] == old.get(k) for k in ROLES) and old.get("ips"):
                ips = old["ips"]
            else:
                ips = [link_ip(key, cfg[key], server["host"], snapshot)
                       for key, server in zip(ROLES, servers)]
            if follow and not all(routeconfig.public4(ip) for ip in ips):
                raise ValueError("Для автозамены нужны серверы с публичными адресами IPv4.")
            cfg["ips"] = ips
            if registry:
                check_primary_endpoints(ips)
            if cfg.get("standbys") or cfg.get("tun_order"):
                from . import chain
                chain.check(directory, "primary", cfg)
            else:
                check(directory, render(cfg, ips))
            # Validate each newly entered endpoint at the exact resolved address
            # before saving. Keep offline checks, rollback and tuning local.
            if not rollback and planned_ips is None:
                for role, ip in zip(ROLES, ips):
                    if nexus.is_link(cfg[role]) and cfg[role] != old.get(role):
                        (verify_nexus or nexus.probe)(directory, cfg[role], cfg["wan"], ip)
        if rollback or main or backup:
            cfg.pop("follow", None)
            if not rollback and old.get("follow"):
                from . import chain
                kept = chain.keep_following(old, cfg)
                if follow is not None:
                    kept = {key: rule for key, rule in kept.items() if key not in ROLES}
                if kept:
                    cfg["follow"] = kept
        if follow:
            cfg["follow"] = {**cfg.get("follow", {}), **follow}
        if cfg != old:
            versions.remember(directory, "primary", old, cfg)
            if old.get("main") and (restore_roles or any(cfg[k] != old.get(k) for k in ROLES)):
                restore_roles = restore_roles or bool(old.get("single")) != bool(cfg.get("single"))
                restore_roles = restore_roles or bool(old.get("same_ip")) != bool(cfg.get("same_ip"))
                save(previous, dict(old, restore_roles=True) if restore_roles else old)
            save(target, cfg)
        return cfg


class PolicyChanged(ValueError):
    """The settings underlying the submitted form have changed."""


def policy_etag(cfg):
    """Use only editable policy data, never credentials or changing telemetry."""
    policy = [dnswire.normalize(cfg.get("dns")), routeconfig.normalize(cfg.get("routing"))]
    raw = json.dumps(policy, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return '"' + hashlib.sha256(raw).hexdigest() + '"'


def _check_policy(cfg, expected):
    # Must run after re-reading the file under the exclusive configuration lock.
    if expected is not None and policy_etag(cfg) != expected:
        raise PolicyChanged("Настройки изменились в другом окне или через CLI. Перечитайте их и повторите правку.")


def update_dns(value, directory=BASE, *, expected=None):
    """Atomic independent DNS edit: no URL, route or endpoint re-resolution."""
    d = dnswire.stored(value)
    target = directory / "config.json"
    with (directory / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        cfg = read(target, {})
        _check_policy(cfg, expected)
        if not cfg.get("rail"):
            raise ValueError("Сначала настройте профиль PBR.")
        if (d["router"] or d["cloud"] or d["intercept"] or d["block_dot"]) and not configured(cfg):
            raise ValueError("Сначала настройте хотя бы один туннель.")
        if d["cloud"]:
            import shutil
            if not shutil.which("ipset"):
                raise ValueError("Для маршрутизации облака UniFi нужен ipset на UDR.")
        if cfg.get("dns") != d:
            cfg["dns"] = d
            save(target, cfg)
    return d


def update_routing(value, directory=BASE, *, expected=None):
    """Atomic independent policy edit. Do not resolve VPS or restart Xray."""
    d = routeconfig.normalize(value)
    target = directory / "config.json"
    with (directory / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        cfg = read(target, {})
        _check_policy(cfg, expected)
        if not cfg.get("rail"):
            raise ValueError("Сначала настройте профиль PBR.")
        if routeconfig.enabled(d):
            if not configured(cfg):
                raise ValueError("Сначала настройте хотя бы один туннель.")
            import shutil
            if not shutil.which("ipset"):
                raise ValueError("Для маршрутизации нужен ipset на UDR.")
        routeconfig.validate_exits(d, cfg.get("routing"), directory)
        if cfg.get("routing") != d:
            cfg["routing"] = d
            save(target, cfg)
    return d


def refresh_lists(directory=BASE):
    """The unprivileged HTTPS service may write BASE, but not /run.
    The controller is the only process that changes the kernel ipsets.
    """
    import secrets
    save(directory / "routes-refresh.json", {"token": secrets.token_hex(16)})


def status(directory=BASE, runtime=RUN):
    from . import events, priority, traffic_mode

    path = directory / "config.json"
    try:
        version = path.stat().st_mtime_ns
    except FileNotFoundError:
        version = None
    cfg = read(path, {})
    state = read(runtime / "state.json", {})
    try:
        current = path.stat().st_mtime_ns
    except FileNotFoundError:
        current = None
    fresh = (bool(cfg) and version == current == state.get("generation")
             and 0 <= time.monotonic() - state.get("stamp", -100) <= 25)
    out = dict(rail=cfg.get("rail"), wan=cfg.get("wan"), tunnels_configured=configured(cfg), **checks(cfg),
               following=bool(cfg.get("follow")), running=fresh, active=state.get("active") if fresh else None,
               preferred=preference(cfg), latency_limit_ms=latency_limit(cfg), loss_limit_pct=loss_limit(cfg),
               temporary_priority=priority.public(priority.current(runtime, current, time.monotonic(), cfg)) if fresh else None,
               telemetry=state.get("telemetry") if fresh else None,
               history=events.switches(state.get("history")) if fresh else [],
               dns=dnswire.normalize(cfg.get("dns")),
               dns_status=state.get("dns") if fresh else None,
               routing=routeconfig.normalize(cfg.get("routing")),
               routing_status=state.get("routing") if fresh else None)
    from . import wan, chain, profiles, guard_policy
    if fresh and state.get("connection_group"):
        out["connection_group"] = state["connection_group"]
    if "tun_order" in cfg:
        out["tun_devices"] = dict(zip(chain.ROLES, chain.names("primary", cfg)))
    out["route_only"] = sorted(profiles.route_only(profiles.read_registry(directory)))
    out["emergency_wan"] = fresh and wan.leased(state)
    out["kill_switch"] = wan.protection(state) if fresh else None
    if mode_state := traffic_mode.status(runtime):
        out["traffic_mode"] = mode_state
    if "compat_targets" in cfg:
        out["custom_target_count"] = len(probe_addresses(cfg["compat_targets"]))
    if fresh and (mode := guard_policy.live_mode(state)):
        out["native_mode"] = mode
    if cfg.get("single"):
        out["single"] = True
        out["backup"] = {"host": None, "mtu": mtu_for(cfg, "backup"), "ok": None}
    if cfg.get("same_ip"):
        out["same_ip"] = True
    servers = chain.servers(cfg) if cfg.get("main") else ({}, {})
    for role, name, server in zip(chain.ROLES, chain.names("primary", cfg), servers):
        view = {k: server.get(k) for k in ("host", "port", "type", "security")}
        ms = state.get("latency", {}).get(name) if fresh else None
        view.update(ok=(ms is not None) if fresh and server else None, ms=ms,
                    quality=state.get("quality", {}).get(name) if fresh and server else None,
                    mtu=chain.mtu_for(cfg, role),
                    mtu_actual=state.get("mtu_actual", {}).get(name) if fresh and server else None)
        out[role] = view
    return out



def apply_tuning(*, directory=BASE, runtime=RUN, timeout=40, **changes):
    """Apply permanent tuning, verify changed previously healthy channels.
    Compare-and-swap on rollback protects concurrent URL/route edits.
    Unlike the experimental MTU benchmark, this is a permanent config change.
    """
    target = directory / "config.json"
    old = read(target, {})
    before = status(directory, runtime)
    new = update(directory=directory, expected=old, **changes)
    changed = [role for role in base_roles(new) if mtu_for(old, role) != mtu_for(new, role)]
    verify = [role for role in changed if before["running"] and before[role]["ok"] is True]
    if not verify:
        return ("Настройки сохранены. Изменённые MTU не проверялись: нет ранее доступного канала."
                if changed else "Настройки сохранены.")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if read(target, {}) != new:
            raise ValueError("Настройки изменились параллельно; автоматический откат отменён.")
        view = status(directory, runtime)
        if all(view[role]["ok"] is True and view[role]["mtu_actual"] == mtu_for(new, role)
               for role in verify):
            if read(target, {}) != new:
                raise ValueError("Настройки изменились параллельно; повторите проверку.")
            if len(verify) == len(changed):
                return "MTU применён, HTTPS через изменённые каналы работает."
            return "MTU применён, ранее доступные каналы проверены. Остальные проверьте отдельно."
        time.sleep(1)
    with (directory / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if read(target, {}) != new:
            raise ValueError("Настройки изменились параллельно; автоматический откат отменён.")
        save(target, old)
    raise ValueError("Не подтверждён новый MTU или HTTPS. Прежняя конфигурация восстановлена; дождитесь восстановления туннеля.")
