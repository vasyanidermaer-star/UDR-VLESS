"""Static adapter selection, checked renders, and scoped child process lifecycle."""

import base64
import functools
import hashlib
import ipaddress
import json
import os
import platform
import re
import secrets
import signal
import socket
import stat
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from . import adapters, chain, config, nexus

VERSION = "udr-connect/1"
BINARY = {"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64", "aarch64": "arm64"}
MISSING = "Модуль подключений не установлен или не прошёл проверку."
ERROR = "Движок отклонил параметры подключения."
IFACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,14}")


def binary(base):
    arch = BINARY.get(platform.machine().lower())
    if not arch:
        raise ValueError(MISSING)
    return Path(base) / "app" / "vless" / ("connect-" + arch)


@functools.lru_cache(maxsize=12)
def _verified(path, stamp, manifest_stamp, version):
    app = path.parent.parent
    expected = next(
        (
            line[:64]
            for line in (app / "SHA256SUMS").read_text("ascii").splitlines()
            if line[64:] == "  vless/" + path.name
        ),
        "",
    )
    if (
        path.is_symlink()
        or not stat.S_ISREG(path.lstat().st_mode)
        or path.stat().st_size > 24 * 1024**2
        or not expected
        or hashlib.sha256(path.read_bytes()).hexdigest() != expected
    ):
        return False
    return (
        subprocess.check_output(
            [str(path), "version"], stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5
        )
        .decode("ascii")
        .strip()
        == version
    )


def bundled_nexus_ready(base):
    return ready(base, "nexus-kit")


def ready(base, kind="connect"):
    try:
        if kind == "nexus":
            nexus.checked(base)
            return True
        path = nexus.bundled(base) if kind == "nexus-kit" else binary(base)
        meta = path.lstat()
        manifest = (path.parent.parent / "SHA256SUMS").lstat()
        return _verified(
            path,
            (meta.st_ino, meta.st_ctime_ns),
            (manifest.st_ino, manifest.st_ctime_ns),
            "udr-nexus/1" if kind == "nexus-kit" else VERSION,
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def capabilities(base):
    ok = ready(base)
    h3 = ready(base, "nexus")
    xray = Path(base) / "xray"
    return {
        k: dict(
            name=name,
            version={"hysteria2": "2.14.1", "amneziawg": "3.1.20261221", "wireguard": "20261024", "nexus": "1"}.get(
                k
            ),
            experimental=k == "nexus",
            available=(
                h3
                if k == "nexus"
                else ok and (k != "vless" or xray.is_file() and not xray.is_symlink() and os.access(xray, os.X_OK))
            ),
            udp=k not in ("http", "https"),
        )
        for k, name in adapters.ENGINES.items()
    }


def public_ip(host):
    host = adapters.host(host)
    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            addresses = [
                ipaddress.ip_address(row[4][0]) for row in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            ]
        except OSError:
            raise ValueError("Не удалось разрешить имя сервера.") from None
    if not addresses or any(
        not v.is_global or v.is_multicast or v.is_reserved or v.is_loopback or getattr(v, "ipv4_mapped", None)
        for v in addresses
    ):
        raise ValueError("Публичный адрес сервера не подтверждён.")
    return str(min(addresses, key=lambda a: a.version))


def keyhex(key):
    return base64.b64decode(adapters._key(key), validate=True).hex()


def uapi(item, resolve=public_ip):
    spec = item["config"]
    iface = spec["interface"]
    ext = adapters.AWG_EXT.intersection(iface)
    adapters.require(
        not item["blocked"]
        and not set(iface) - adapters.WG_IF - adapters.AWG_EXT
        and bool(ext) == (item["type"] == "amneziawg")
    )
    lines = ["private_key=" + keyhex(iface["privatekey"])]
    for k in sorted(ext):
        v = adapters.text(iface[k], 2048)
        lines.append(k + "=" + v)
    lines.append("listen_port=" + str(adapters.number(iface.get("listenport", 0), 0)))
    for p in spec["peers"]:
        adapters.require(not set(p) - adapters.WG_PEER)
        lines.append("public_key=" + keyhex(p["publickey"]))
        if "presharedkey" in p:
            lines.append("preshared_key=" + keyhex(p["presharedkey"]))
        host, port = adapters.endpoint(p["endpoint"])
        lines.append("endpoint=" + adapters.authority(str(ipaddress.ip_address(resolve(host))), port))
        for subnet in p["allowedips"]:
            lines.append("allowed_ip=" + str(ipaddress.ip_network(subnet)))
        if "persistentkeepalive" in p:
            lines.append("persistent_keepalive_interval=" + str(adapters.number(p["persistentkeepalive"], 0)))
    return "\n".join(lines) + "\n"


def bridge_port(bridge):
    return {
        "device": "lo",
        "host": "127.0.0.1",
        "allow": ["127.0.0.1/32"],
        "mode": "socks5",
        "udp": True,
        "user": bridge["user"],
        "password": bridge["password"],
        "port": bridge["port"],
    }


def xray_render(item, ip, wan, bridge):
    out = adapters.xray_out(item, ip, wan)
    account = {"user": bridge["user"], "pass": bridge["password"]}
    return {
        "log": {"loglevel": "none", "access": "none", "error": "none"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": bridge["port"],
                "protocol": "socks",
                "settings": {"auth": "password", "accounts": [account], "udp": True, "ip": "127.0.0.1"},
            }
        ],
        "outbounds": [out],
    }


def tun_render(existing, bridge):
    # Keep the existing PBR-owned Xray TUN and nothing else from the old outlet.
    settings = existing["inbounds"][0]["settings"]
    adapters.require(chain.allowed(settings["name"]))
    peer = {
        "address": "127.0.0.1",
        "port": bridge["port"],
        "users": [{"user": bridge["user"], "pass": bridge["password"]}],
    }
    return {
        "log": {"loglevel": "none", "access": "none", "error": "none"},
        "inbounds": [{"protocol": "tun", "tag": "tun", "settings": settings}],
        "outbounds": [{"tag": "group", "protocol": "socks", "settings": {"servers": [peer]}}],
    }


def _nexus_device(item, base, runtime):
    cfg = config.read(base / "config.json", {})
    state = config.read(runtime / "state.json", {})
    version = (base / "config.json").stat().st_mtime_ns
    if (
        cfg.get("main")
        and state.get("generation") == version
        and not state.get("connection_group")
        and state.get("pbr_ok") is True
        and state.get("kill_switch") is True
        and not state.get("wan_until")
        and 0 <= time.monotonic() - state.get("stamp", -100) < 25
        and ready(base, "nexus")
    ):
        names = chain.names("primary", cfg)
        for i, role in enumerate(chain.roles(names)):
            link = chain.link_at(cfg, role)
            dev = names[i]
            if (
                state.get("active") == dev
                and nexus.is_link(link)
                and link == nexus.encode({k: v for k, v in item["config"].items() if k != "version"})
            ):
                return dev
    raise ValueError("Подключите этот профиль Nexus в разделе «Туннели» и проверьте его состояние.")


def render(
    item, group, wan, *, resolve=public_ip, internal=None, base=config.BASE, runtime=config.RUN, standby=False
):
    """Render an outbound and optional loopback-only Xray sidecar. Never spawn from a file path in a record."""
    proto = item["type"]
    opts = item["config"]
    adapters.require(proto in adapters.ENGINES and not item["blocked"] and IFACE.fullmatch(wan))
    ports = [] if standby else [*group["ports"], bridge_port(group["bridge"])]
    dns = group["dns"]
    launch = dict(
        version=1, kind=proto, wan=wan, ports=ports, dns=dns, interval=0 if standby else group["interval"]
    )
    companion = None
    if proto in ("amneziawg", "wireguard"):
        local = opts["interface"]
        launch.update(
            uapi=uapi(item, resolve),
            mtu=local.get("mtu", 1420),
            addresses=[str(ipaddress.ip_interface(ip).ip) for ip in local["address"]],
        )
    elif proto == "nexus":
        launch["wan"] = _nexus_device(item, base, runtime)
    elif proto != "direct":
        ip = resolve(item["server"])
        launch.update(server=item["server"], address=ip, port=item["port"])
        if proto == "vless":
            adapters.require(internal and ipaddress.ip_address(ip).version == 4)
            companion = xray_render(item, ip, wan, internal)
            launch.update(address="127.0.0.1", **internal)
        elif proto == "hysteria2":
            adapters.require(
                not set(opts)
                - {"auth", "tls", "quic", "bandwidth", "fastOpen", "disableUDP", "timeout", "udpIdleTimeout"}
            )
            launch.update(opts)
        else:
            launch.update(user=opts["user"], password=opts["password"])
    return launch, companion


def ephemeral(exclude=()):
    for _ in range(12):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        if port not in exclude:
            return dict(port=port, user=secrets.token_hex(8), password=secrets.token_hex(28))
    raise ValueError("Нет свободного локального порта.")


def check_worker(base, opts):
    if not ready(base):
        raise ValueError(MISSING)
    raw = json.dumps(opts, ensure_ascii=False).encode()
    if len(raw) > 512 * 1024:
        raise ValueError(ERROR)
    try:
        rc = subprocess.run(
            [str(binary(base)), "check"], input=raw, timeout=6, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        ).returncode
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError(MISSING) from None
    if rc != 0:
        raise ValueError(ERROR)
    return raw


def _stop(proc):
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2)
    if proc.stdout:
        proc.stdout.close()


class Worker:
    """One selected transport per group. No shell, inherited proxies, or secrets in argv."""

    def __init__(self, base, runtime, item, group, wan, *, resolve=public_ip, standby=False):
        self.base = base
        self.id = item["id"]
        self.item = item
        self.child = self.xray = self.tmp = None
        self._key_lock = None
        self.status = {}
        self.started = time.monotonic()
        self.standby = standby
        self.ready = threading.Event()
        launch, sidecar = render(
            item,
            group,
            wan,
            base=base,
            runtime=runtime,
            resolve=resolve,
            internal=ephemeral([group["bridge"]["port"]]) if item["type"] == "vless" else None,
            standby=standby,
        )
        raw = check_worker(base, launch)
        opts = dict(
            env={
                "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                "LANG": "C",
                "GOMAXPROCS": "2",
                "GOMEMLIMIT": "72MiB",
                "HOME": "/nonexistent",
            },
            stderr=subprocess.DEVNULL,
        )
        try:
            if item["type"] in ("wireguard", "amneziawg"):
                from . import core, tunnel_link

                shared = runtime.parent if runtime.name.startswith("profile-") else runtime
                lease = core._lock(shared / (".wg-" + tunnel_link.key_id(item) + ".lock"))
                lease.__enter__()
                self._key_lock = lease
            if sidecar:
                self.tmp = tempfile.TemporaryDirectory(prefix="connection-", dir=runtime)
                path = Path(self.tmp.name) / "local.json"
                config.save(path, sidecar)
                exe = base / "xray"
                adapters.require(exe.is_file() and not exe.is_symlink(), ERROR)
                cmd = [str(exe), "run"]
                subprocess.run(
                    [*cmd, "-test", "-c", str(path)],
                    check=True,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    timeout=8,
                    **opts,
                )
                self.xray = subprocess.Popen(
                    [*cmd, "-c", str(path)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, **opts
                )
                # Do not publish a proxy until the authenticated sidecar has bound.
                end = time.monotonic() + 5
                while self.xray.poll() is None and time.monotonic() < end:
                    try:
                        with socket.create_connection(("127.0.0.1", launch["port"]), timeout=0.3) as sock:
                            sock.sendall(b"\x05\x01\x02")
                            if sock.recv(2) == b"\x05\x02":
                                break
                    except OSError:
                        time.sleep(0.07)
                else:
                    raise ValueError(ERROR)
            self.child = subprocess.Popen(
                [str(binary(base)), "probe" if standby else "run"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                **opts,
            )
            self.child.stdin.write(raw)
            self.child.stdin.close()
            self.thread = threading.Thread(target=self._read, daemon=True, name="connection-status")
            self.thread.start()
            if not standby and (not self.ready.wait(6) or not self.alive or not self.status):
                raise ValueError(ERROR)
        except Exception:
            self.close()
            raise ValueError(ERROR) from None

    @property
    def alive(self):
        return (
            self.child is not None and self.child.poll() is None and (self.xray is None or self.xray.poll() is None)
        )

    def _read(self):
        try:
            while True:
                raw = self.child.stdout.readline(32769)
                if not raw or len(raw) > 32768:
                    break
                data = json.loads(raw)
                if not isinstance(data, dict):
                    break
                self.status = data
                self.ready.set()
        except (ValueError, OSError, RecursionError):
            pass
        finally:
            self.ready.set()

    def probe(self, full):
        if self.alive and not self.standby and not self.status.get("checking"):
            self.child.send_signal(signal.SIGUSR1 if full else signal.SIGUSR2)

    def close(self):
        try:
            _stop(self.child)
            _stop(self.xray)
            if self.tmp:
                self.tmp.cleanup()
        finally:
            if self._key_lock is not None:
                self._key_lock.__exit__(None, None, None)
                self._key_lock = None
