"""Atomic textfile for Prometheus and optional read-only, scoped LAN listener."""
import ipaddress
import os
import socketserver
import tempfile
import time
from pathlib import Path

from . import chain, config, integrations, metrics, web_network

FILE = "exporter.json"
TEXT = "metrics.prom"
STATUS = "exporter-state.json"
PERIOD = 15
DEFAULT = {"compat": False}
INVALID = "Укажите частный адрес IPv4, порт 1024–65535 и разрешённые частные подсети для метрик."
STALE = "Настройки Prometheus изменились. Обновите сведения о метриках."
CONFIRM = "Для доступа к метрикам без шифрования подтвердите HTTP."
_ALLOWED = tuple(ipaddress.IPv4Network(raw) for raw in web_network.PRIVATE)


def normalize(data):
    if not isinstance(data, dict) or type(data.get("compat")) is not bool:
        raise ValueError(INVALID)
    if set(data) == {"compat"}:
        return dict(data)
    if (set(data) != {"bind", "port", "allow", "compat"} or not isinstance(data["bind"], str)
            or type(data["port"]) is not int or not 1024 <= data["port"] <= 65535):
        raise ValueError(INVALID)
    try:
        addr = ipaddress.IPv4Address(data["bind"])
        nets = web_network.normalize(dict(allow=data["allow"], hosts=[]))["allow"]
        if (not any(addr in net for net in _ALLOWED)
                or any(not any(ipaddress.IPv4Network(raw).subnet_of(net) for net in _ALLOWED) for raw in nets)):
            raise ValueError
    except ValueError:
        raise ValueError(INVALID) from None
    return dict(data, bind=str(addr), allow=nets)


def settings(base=config.BASE):
    return normalize(config.read_settings(base / FILE, limit=4096, default=DEFAULT, error=INVALID))


def configure(data, base=config.BASE, *, confirm="", expected=None):
    from . import core
    policy = normalize(data)
    if "bind" in policy and confirm != "HTTP":
        raise ValueError(CONFIRM)
    with core._lock(base / ".config.lock"):
        if expected is not None and expected != chain.revision(settings(base)):
            raise ValueError(STALE)
        if policy == DEFAULT:
            (base / FILE).unlink(missing_ok=True)
        else:
            config.save(base / FILE, policy)


def status(base=config.BASE, runtime=config.RUN):
    policy = settings(base)
    state = config.read(runtime / STATUS, {})
    stamp = state.get("stamp") if isinstance(state, dict) else None
    fresh = (type(stamp) in (float, int) and 0 <= time.monotonic() - stamp <= 2 * PERIOD
             and state.get("settings") == policy and (runtime / TEXT).is_file())
    return dict(settings=policy, file=str(runtime / TEXT), fresh=fresh,
                listening=fresh and state.get("listening") is True)


def panel(base=config.BASE, runtime=config.RUN):
    from . import transfer
    result = status(base, runtime)
    result["expected"] = chain.revision(result["settings"])
    draft = config.read(base / "config.json", {}).get("service_draft")
    if draft is not None:
        result["draft"] = transfer.services(draft)
    return result


def review(data):
    if (not isinstance(data, dict) or set(data) != {"expected", "settings", "password", "confirm"}
            or not isinstance(data["password"], str) or not isinstance(data["expected"], str)
            or not chain.HASH.fullmatch(data["expected"])):
        raise ValueError(INVALID)
    policy = normalize(data["settings"])
    if data["confirm"] != ("HTTP" if "bind" in policy else ""):
        raise ValueError(CONFIRM)
    return policy


def _legacy(snapshot):
    """Expose the subset with meaningful equivalents on a VLESS tunnel."""
    primary = snapshot["profiles"]["primary"]
    lines = []
    fields = (("up", "tunnel_up", 1), ("active", "active", 1), ("rx_bytes", "rx_bytes_total", 1),
              ("tx_bytes", "tx_bytes_total", 1), ("probe_loss_ratio", "probe_loss_percent", 100),
              ("latency_seconds", "probe_rtt_ms", 1000))
    for key, name, scale in fields:
        kind = "counter" if name.endswith("_total") else "gauge"
        lines.append(f"# TYPE awg_{name} {kind}")
        for role, row in primary["channels"].items():
            if row[key] is not None:
                value = row[key] * scale
                lines.append(f'awg_{name}{{tunnel="{role}"}} {value}')
    lines.extend(["# TYPE awg_forced gauge", f'awg_forced {int(bool(primary["temporary_priority"]))}'])
    free = snapshot["host"]["disk_free_bytes"]
    if free is not None:
        lines.extend(["# TYPE awg_data_free_bytes gauge", f"awg_data_free_bytes {free}"])
    return "\n".join(lines) + "\n"


def _publish(base, runtime, compat):
    data = integrations.snapshot(base, runtime) if compat else metrics.snapshot(base, runtime)
    payload = (metrics.prometheus(data) + (_legacy(data) if compat else "")).encode("utf-8")
    fd, tmp = tempfile.mkstemp(prefix=".metrics-", dir=runtime)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
        os.replace(tmp, runtime / TEXT)
    finally:
        Path(tmp).unlink(missing_ok=True)
    return payload


def _request(sock, authority):
    # Only a single HTTP/1.x request, no body, no pipelining, no proxy URLs.
    limit = time.monotonic() + 1
    buf = bytearray()
    while len(buf) < 8192 and b"\r\n\r\n" not in buf:
        remaining = limit - time.monotonic()
        if remaining <= 0:
            return False
        sock.settimeout(remaining)
        part = sock.recv(8192 - len(buf))
        if not part:
            return False
        buf.extend(part)
    if not buf.endswith(b"\r\n\r\n"):
        return False
    line, *headers = bytes(buf[:-4]).split(b"\r\n")
    if line not in (b"GET /metrics HTTP/1.1", b"GET /metrics HTTP/1.0"):
        return False
    seen = False
    for header in headers:
        key, sep, value = header.partition(b":")
        key = key.lower()
        if (not sep or not key or key.strip() != key or b"\n" in header or b"\r" in header
                or key in (b"authorization", b"cookie", b"origin", b"referer", b"content-length", b"transfer-encoding")):
            return False
        if key == b"host":
            if seen or value.strip() != authority:
                return False
            seen = True
    return seen


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        srv, sock = self.server, self.request
        try:
            ok = _request(sock, srv.authority)
            if (not ok or srv.stop.is_set() or settings(srv.base) != srv.policy
                    or time.monotonic() - srv.stamp > PERIOD * 2):
                sock.sendall(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                return
            sock.settimeout(1)
            sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\n"
                         b"Connection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
                         b"Content-Length: " + str(len(srv.payload)).encode() + b"\r\n\r\n" + srv.payload)
        except (OSError, ValueError, RecursionError):
            return


class _Listener(socketserver.TCPServer):
    allow_reuse_address = True
    timeout = 1

    def __init__(self, base, policy, stop):
        self.base, self.policy, self.stop = base, policy, stop
        self.authority = f'{policy["bind"]}:{policy["port"]}'.encode("ascii")
        super().__init__((policy["bind"], policy["port"]), _Handler)

    def verify_request(self, request, client_address):
        return web_network.allows(self.policy, client_address[0])


def run(stop, base=config.BASE, runtime=config.RUN):
    listener, policy = None, None
    next_write = 0.0
    try:
        while not stop.is_set():
            current = settings(base)
            if current != policy:
                if listener:
                    listener.server_close()
                    listener = None
                policy, next_write = current, 0.0
            if time.monotonic() >= next_write:
                payload = _publish(base, runtime, policy["compat"])
                if not listener and "bind" in policy:
                    try:
                        listener = _Listener(base, policy, stop)
                    except OSError:
                        # Keep the textfile live while the LAN address or port is unavailable.
                        pass
                stamp = time.monotonic()
                if listener:
                    listener.payload, listener.stamp = payload, stamp
                config.save(runtime / STATUS, dict(stamp=stamp, settings=policy, listening=bool(listener)))
                next_write = stamp + PERIOD
            if listener:
                listener.timeout = max(0, min(1, next_write - time.monotonic()))
                listener.handle_request()
            else:
                stop.wait(max(0, min(1, next_write - time.monotonic())))
    finally:
        if listener:
            listener.server_close()
        for name in (TEXT, STATUS):
            (runtime / name).unlink(missing_ok=True)
