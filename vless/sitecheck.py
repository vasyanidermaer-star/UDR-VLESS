"""Opt-in comparison of one public HTTPS origin over VLESS and WAN."""
import ipaddress
import re
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor

from . import chain, config, dnswire, pbr, routeconfig, wantrace

INVALID = "Укажите публичное DNS-имя без пути, порта и схемы."
STALE = "Нет подтверждённого активного туннеля или маршрут изменился. Повторите проверку."


def validate(domain, direct):
    if direct is not True:
        raise ValueError("Подтвердите прямой запрос через WAN.")
    if not isinstance(domain, str) or not domain.isascii():
        raise ValueError(INVALID)
    name = dnswire.hostname(domain.removesuffix("."))
    if (not re.search("[a-z]", name.rsplit(".", 1)[-1]) or
            name.endswith((".local", ".lan", ".internal", ".invalid", ".localhost", ".home.arpa", ".arpa"))):
        raise ValueError(INVALID)
    return dict(domain=name, direct=True)


def context(directory, runtime):
    path = directory / "config.json"
    version = path.stat().st_mtime_ns
    cfg = config.read(path)
    state = config.read(runtime / "state.json", {})
    active = state.get("active")
    if (not config.configured(cfg) or active not in chain.names("primary", cfg)
            or active not in dnswire.TUN_IP or not state.get("pbr_ok") or state.get("kill_switch") is not True
            or state.get("wan_until") or state.get("generation") != version or state.get("mtu_test")
            or state.get("latency", {}).get(active) is None
            or not config.request_current(state.get("stamp"), time.monotonic(), 25)
            or version != path.stat().st_mtime_ns):
        raise ValueError(STALE)
    pid = state.get("pids", {}).get(active)
    if type(pid) is not int or pid <= 0:
        raise ValueError(STALE)
    return version, active, pid, pbr._validate(cfg)["wan"], tuple(chain.addresses(cfg))


def request(name, ip, device, tls):
    # A single numeric address is pinned for both paths. No proxy settings,
    # credentials, redirects, response bodies, retries or application cookies.
    stage, result = "bind", {}
    start = time.monotonic()
    def left():
        remain = 6 - (time.monotonic() - start)
        if remain <= 0:
            raise TimeoutError
        return remain
    def elapsed():
        return max(1, round(1000 * (time.monotonic() - start)))
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode("ascii") + b"\0")
            if device in dnswire.TUN_IP:
                sock.bind((dnswire.TUN_IP[device], 0))
            stage = "connect"
            sock.settimeout(left())
            sock.connect((ip, 443))
            result["tcp_ms"] = elapsed()
            stage = "tls"
            sock.settimeout(left())
            with tls.wrap_socket(sock, server_hostname=name) as conn:
                result["tls_ms"] = elapsed()
                stage = "http"
                conn.settimeout(left())
                conn.sendall(("GET / HTTP/1.1\r\nHost: " + name + "\r\nConnection: close\r\n\r\n").encode("ascii"))
                head = bytearray()
                while b"\r\n" not in head and len(head) < 4096:
                    conn.settimeout(left())
                    chunk = conn.recv(4096 - len(head))
                    if not chunk:
                        break
                    head.extend(chunk)
                match = re.match(rb"HTTP/1\.[01] ([1-5]\d\d)(?: |\r\n)", head)
                if not match:
                    raise ValueError
                result["status"] = int(match[1])
    except ssl.SSLCertVerificationError:
        result["error"] = "certificate"
    except (OSError, ValueError, UnicodeError):
        result["error"] = stage
    return dict(result, ms=elapsed())


def compare(domain, direct, directory=config.BASE, runtime=config.RUN):
    from . import routecheck
    name = validate(domain, direct)["domain"]
    snapshot = context(directory, runtime)
    _, active, _, wan, protected = snapshot
    resolved = routecheck.resolve(name + ".")
    if not resolved or not all(routeconfig.public4(ip) and ip not in protected for ip in resolved):
        raise ValueError("Нужен публичный IPv4 сайта. Проверка не запущена.")
    ip = str(ipaddress.IPv4Address(resolved[0]))
    if not wantrace._route_uses_wan(ip, wan) or context(directory, runtime) != snapshot:
        raise ValueError(STALE)
    tls = ssl.create_default_context()
    with ThreadPoolExecutor(max_workers=2) as pool:
        jobs = {key: pool.submit(request, name, ip, device, tls)
                for key, device in (("tunnel", active), ("wan", wan))}
        results = {key: job.result() for key, job in jobs.items()}
    if context(directory, runtime) != snapshot:
        raise ValueError(STALE)
    return dict(domain=name, ip=ip, active=active, **results)
