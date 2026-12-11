"""Local configuration. Write both URLs atomically after testing both clients."""
import fcntl
import ipaddress
import json
import os
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from .links import parse_pair, xray_conf
from . import dnswire, routeconfig

BASE = Path("/data/udr-vless")
RUN = Path("/run/udr-vless")
NAMES = ("vlmain", "vlbackup")
ROLES = ("main", "backup")
TUN_IP = {"vlmain": "198.18.253.1", "vlbackup": "198.18.253.2"}


def read(path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        if default is not None:
            return default
        raise


def save(path, data):
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def resolve(host):
    try:
        ip = ipaddress.IPv4Address(socket.gethostbyname(host))
    except (OSError, ValueError, UnicodeError):
        raise ValueError("Не удалось получить IPv4 одного из серверов. Проверьте адрес и DNS.") from None
    if (ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local
            or ip.is_reserved or str(ip) in TUN_IP.values()):
        raise ValueError("Недопустимый IPv4 сервера.")
    return str(ip)


def settings(cfg):
    return parse_pair(cfg["main"], cfg["backup"])


def integer(value, low, high, label):
    if type(value) is not int or not low <= value <= high:
        raise ValueError("%s: целое число от %d до %d." % (label, low, high))
    return value


def mtu_for(cfg, role):
    if role not in ROLES:
        raise ValueError("Неизвестный канал.")
    return integer(cfg.get("mtu_" + role, cfg.get("mtu", 1400)), 1280, 1500, "MTU")


def preference(cfg):
    value = cfg.get("preferred", "auto")
    if value not in ("auto", "main", "backup"):
        raise ValueError("Режим: auto, main или backup.")
    return value


def render(cfg, ips):
    if len(ips) != 2 or ips[0] == ips[1]:
        raise ValueError("У серверов совпадает IPv4. Укажите два разных сервера.")
    return {n: xray_conf(n, srv, ip, mtu_for(cfg, role), cfg["wan"])
            for role, n, srv, ip in zip(ROLES, NAMES, settings(cfg), ips)}


def check(directory, configs):
    # The files are never passed as strings on the command line. Suppress
    # Xray diagnostics, which can quote invalid tokens or parts of the URI.
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        for name in NAMES:
            path = Path(tmp) / (name + ".json")
            save(path, configs[name])
            try:
                result = subprocess.run([str(directory / "xray"), "run", "-test", "-c", str(path)],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=12)
            except (OSError, subprocess.TimeoutExpired):
                raise ValueError("Не удалось запустить проверку Xray.") from None
            if result.returncode:
                which = "основного" if name == "vlmain" else "резервного"
                raise ValueError("Xray отклонил параметры %s сервера." % which)


def update(main="", backup="", *, route=None, recover=None, mtu=None, mtu_main=None,
           mtu_backup=None, preferred=None, rollback=False, directory=BASE, expected=None):
    target = directory / "config.json"
    previous = directory / "previous.json"
    with (directory / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        old = read(target, {})
        if expected is not None and old != expected:
            raise ValueError("Конфигурация UDR изменилась во время установки. Проверьте её и повторите настройку VPS.")
        cfg = old.copy()
        if route is not None:
            cfg.update(route)
        if not cfg.get("rail"):
            raise ValueError("Сначала выберите отдельный профиль PBR в мастере установки.")
        cfg["recover"] = integer(recover if recover is not None else cfg.get("recover", 60),
                                 0, 86400, "Время возврата")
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
        tuning = any(v is not None for v in (recover, mtu, mtu_main, mtu_backup, preferred))
        if rollback:
            before = read(previous, {})
            if not before.get("main"):
                raise ValueError("Нет предыдущей пары серверов.")
            main, backup = before["main"], before["backup"]
        cfg.update(main=main.strip() or cfg.get("main", ""), backup=backup.strip() or cfg.get("backup", ""))
        if cfg["main"] or cfg["backup"] or (route is None and (not tuning or main or backup or rollback)):
            servers = settings(cfg)
            if tuning and route is None and not rollback and all(cfg[k] == old.get(k) for k in ROLES) and old.get("ips"):
                ips = list(old["ips"])
            else:
                ips = []
                for i, (key, server) in enumerate(zip(ROLES, servers)):
                    try:
                        ip = resolve(server["host"])
                    except ValueError:
                        if cfg[key] != old.get(key) or not old.get("ips"):
                            raise
                        ip = old["ips"][i]
                    ips.append(ip)
            cfg["ips"] = ips
            check(directory, render(cfg, ips))
        if cfg != old:
            if old.get("main") and any(cfg[k] != old[k] for k in ROLES):
                save(previous, old)
            save(target, cfg)
        return cfg


def update_dns(value, directory=BASE):
    """Atomic independent DNS edit: no URL, route or endpoint re-resolution."""
    d = dnswire.normalize(value)
    target = directory / "config.json"
    with (directory / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        cfg = read(target, {})
        if not cfg.get("rail"):
            raise ValueError("Сначала настройте профиль PBR.")
        if (d["router"] or d["intercept"] or d["block_dot"]) and not (cfg.get("main") and cfg.get("backup")):
            raise ValueError("Сначала подключите оба VLESS-сервера.")
        if d["cloud"]:
            import shutil
            if not shutil.which("ipset"):
                raise ValueError("Для маршрутизации облака UniFi нужен ipset на UDR.")
        if cfg.get("dns") != d:
            cfg["dns"] = d
            save(target, cfg)
    return d


def update_routing(value, directory=BASE):
    """Atomic independent policy edit. Do not resolve VPS or restart Xray."""
    d = routeconfig.normalize(value)
    target = directory / "config.json"
    with (directory / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        cfg = read(target, {})
        if not cfg.get("rail"):
            raise ValueError("Сначала настройте профиль PBR.")
        if routeconfig.enabled(d):
            if not (cfg.get("main") and cfg.get("backup")):
                raise ValueError("Сначала подключите оба VLESS-сервера.")
            import shutil
            if not shutil.which("ipset"):
                raise ValueError("Для маршрутизации нужен ipset на UDR.")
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
    out = dict(rail=cfg.get("rail"), wan=cfg.get("wan"), recover=cfg.get("recover", 60),
               running=fresh, active=state.get("active") if fresh else None,
               preferred=preference(cfg), telemetry=state.get("telemetry") if fresh else None,
               history=state.get("history", []) if fresh else [],
               dns=dnswire.normalize(cfg.get("dns")),
               dns_status=state.get("dns") if fresh else None,
               routing=routeconfig.normalize(cfg.get("routing")),
               routing_status=state.get("routing") if fresh else None)
    servers = settings(cfg) if cfg.get("main") else ({}, {})
    for role, name, server in zip(ROLES, NAMES, servers):
        view = {k: server.get(k) for k in ("host", "port", "type", "security")}
        ms = state.get("latency", {}).get(name) if fresh else None
        view.update(ok=(ms is not None) if fresh and server else None, ms=ms,
                    mtu=mtu_for(cfg, role),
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
    changed = [role for role in ROLES if mtu_for(old, role) != mtu_for(new, role)]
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
