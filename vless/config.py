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


def render(cfg, ips):
    if len(ips) != 2 or ips[0] == ips[1]:
        raise ValueError("У серверов совпадает IPv4. Укажите два разных сервера.")
    return {n: xray_conf(n, srv, ip, cfg["mtu"], cfg["wan"])
            for n, srv, ip in zip(NAMES, settings(cfg), ips)}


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


def update(main="", backup="", *, route=None, recover=None, mtu=None, rollback=False,
           directory=BASE, expected=None):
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
        cfg["recover"] = recover if recover is not None else cfg.get("recover", 60)
        cfg["mtu"] = mtu if mtu is not None else cfg.get("mtu", 1400)
        if not 0 <= cfg["recover"] <= 86400 or not 1280 <= cfg["mtu"] <= 1500:
            raise ValueError("Время возврата от 0 до 86400 секунд, MTU от 1280 до 1500.")
        if rollback:
            before = read(previous, {})
            if not before.get("main"):
                raise ValueError("Нет предыдущей пары серверов.")
            main, backup = before["main"], before["backup"]
        cfg.update(main=main.strip() or cfg.get("main", ""), backup=backup.strip() or cfg.get("backup", ""))
        if cfg["main"] or cfg["backup"] or route is None:
            servers = settings(cfg)
            ips = []
            for i, (key, server) in enumerate(zip(ROLES, servers)):
                # A DNS failure on an unchanged channel must not prevent
                # saving a new URL for the other one.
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


def status(directory=BASE, runtime=RUN):
    cfg = read(directory / "config.json", {})
    state = read(runtime / "state.json", {})
    fresh = (bool(cfg) and state.get("generation") == (directory / "config.json").stat().st_mtime_ns
             and 0 <= time.monotonic() - state.get("stamp", -100) <= 25)
    out = dict(rail=cfg.get("rail"), wan=cfg.get("wan"), recover=cfg.get("recover", 60),
               running=fresh, active=state.get("active") if fresh else None)
    servers = settings(cfg) if cfg.get("main") else ({}, {})
    for role, name, server in zip(ROLES, NAMES, servers):
        view = {k: server.get(k) for k in ("host", "port", "type", "security")}
        ms = state.get("latency", {}).get(name) if fresh else None
        view.update(ok=(ms is not None) if fresh and server else None, ms=ms)
        out[role] = view
    return out
