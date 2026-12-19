"""Opt-in diagnostics bound to one public destination and a named egress.

Xray terminates TCP on the router. A SYN-ACK there cannot confirm the remote
site, and an inner TTL cannot reveal hops beyond that proxy.
"""
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import re
import secrets
import socket
import ssl
import statistics
import struct
import subprocess
import time

from . import bench, chain, config, diagnostics, dnswire, pbr, probes, profiles, reports, routeconfig, shared, sitecheck, wantrace

FIELDS = {
    "path-ping": {"target", "method", "count"},
    "path-trace": {"target", "hops"},
    "path-ip": set(),
    "path-speed": {"streams", "mib"},
}
COMMON = {"profile", "role", "direct"}
INVALID = "Укажите одно публичное доменное имя или IPv4 без схемы, порта и пути."
CHANGED = "Выбранный маршрут или процесс изменился. Повторите проверку."
BAD = "Проверьте параметры выхода и подтверждение прямого запроса."


def target(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 254 or not value.isascii():
        raise ValueError(INVALID)
    try:
        if re.fullmatch(r"[0-9.]+", value):
            if routeconfig.public4(value):
                return str(ipaddress.IPv4Address(value))
        else:
            name = sitecheck.validate(value, True)["domain"]
            if "." in name and not name.endswith((".onion", ".home", ".test", ".example")):
                return name
    except ValueError:
        pass
    raise ValueError(INVALID)


def validate(kind, fields):
    if (kind not in FIELDS or not isinstance(fields, dict) or set(fields) != COMMON | FIELDS[kind]
            or fields["profile"] not in chain.SLOTS or type(fields["direct"]) is not bool):
        raise ValueError(BAD)
    role = fields["role"]
    if (role not in (*chain.ROLES, "wan", "all")
            or role == "all" and kind not in ("path-speed", "path-ip")
            or role != "all" and fields["direct"] != (role == "wan")):
        raise ValueError(BAD)
    if "target" in fields:
        target(fields["target"])
    if kind == "path-ping":
        config.integer(fields["count"], 1, 10, "Число проб")
        if fields["method"] not in ("auto", "tcp", "icmp") or role != "wan" and fields["method"] == "icmp":
            raise ValueError("ICMP доступен только при выборе WAN. Для VLESS выберите TCP с проверкой TLS.")
    if kind == "path-trace":
        config.integer(fields["hops"], 1, 30, "Число переходов")
    if kind == "path-speed" and (type(fields["streams"]) is not int or fields["streams"] not in bench.STREAMS
                                 or type(fields["mib"]) is not int or fields["mib"] not in bench.SIZES
                                 or role == "all" and fields["mib"] > 16):
        raise ValueError("Для всех каналов выберите до 16 МиБ на замер и допустимое число соединений.")


def _entry(profile):
    path, _ = diagnostics.locations(profile)
    version = path.stat().st_mtime_ns
    cfg = config.read(path) if profile == "primary" else profiles.read_registry(config.BASE).get(profile, {})
    if (not (cfg.get("main") or cfg.get("shared")) or profile != "primary" and not cfg.get("enabled")
            or path.stat().st_mtime_ns != version):
        raise ValueError("Выберите включённый профиль с каналами VLESS.")
    return path, version, cfg


def _resolve(name, device):
    if name.replace(".", "").isdigit():
        return name
    # Avoid a DNS request through an unintended uplink. No system resolver
    # fallback. Only a public A record in the CNAME chain may be used.
    labels = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split("."))
    msg = secrets.token_bytes(2) + struct.pack("!5H", 0x0100, 1, 0, 0, 0) + labels + b"\0\0\1\0\1"
    answer = diagnostics._doh_request(device, msg)
    if answer and not dnswire.validate_answer(msg, answer) & 0x020f:
        rows = dnswire.cloud_answers(answer)
        if rows and routeconfig.public4(rows[0][0]):
            return rows[0][0]
    raise ValueError(INVALID)


def _tls(device, address, name, ctx):
    """Measure an authenticated response without fetching the page."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode("ascii") + b"\0")
        sock.settimeout(4)
        start = time.monotonic()
        sock.connect((address, 443))
        sock.settimeout(max(.01, 6 - (time.monotonic() - start)))
        with ctx.wrap_socket(sock, server_hostname=name):
            return max(1, round(1000 * (time.monotonic() - start)))


def _latency(device, wan, name, address, method, count):
    selected, samples = method, []
    if not wan:
        selected = "tcp_tls"
        ctx = ssl.create_default_context()
    if selected == "auto":
        first = diagnostics.safe(probes._icmp, device, address)
        selected = "tcp" if first is None else "icmp"
        if first is not None:
            samples.append(first)
    for _ in range(count - len(samples)):
        if selected == "tcp_tls":
            samples.append(diagnostics.safe(_tls, device, address, name, ctx))
        else:
            samples.append(diagnostics.safe(probes._icmp if selected == "icmp" else probes._tcp, device, address))
    good = [t for t in samples if t is not None]
    return dict(ok=len(good) == count, method=selected, samples_ms=samples, received=len(good),
                median_ms=statistics.median(good) if good else None,
                failed_pct=round(100 * (count - len(good)) / count, 1))


def _speed(device, address, streams, mib):
    def download(size):
        command = bench._bound_download(device, address, size, 24, "%{http_code} %{size_download}")
        job = subprocess.run(command, timeout=27, capture_output=True)
        return not job.returncode and job.stdout.split() == [b"200", str(size).encode()]

    total = mib * bench.MIB
    samples = []
    with ThreadPoolExecutor(max_workers=streams) as pool:
        for count in (1, streams):
            start = time.monotonic()
            complete = list(pool.map(download, [total // count] * count))
            elapsed = max(.001, time.monotonic() - start)
            samples.append(dict(streams=count, seconds=round(elapsed, 2),
                                mbps=round(total * 8 / elapsed / 1e6, 2) if all(complete) else None))
    upload = diagnostics.safe(diagnostics.upload, device, address, mib if mib <= 16 else 16, 24)
    return dict(ok=upload is not None and all(row["mbps"] is not None for row in samples),
                samples=samples, mib=mib, upload_mbps=upload)


def _one(kind, fields, role, entry, show):
    path, generation, cfg = entry
    profile = fields["profile"]
    direct = role == "wan"
    ref = shared.probe_ref(profile, role) if "shared" in cfg and not direct else None
    if "shared" in cfg and not direct and (not ref or ref.generation != generation):
        raise ValueError(CHANGED)
    device = (pbr._validate(cfg)["wan"] if direct else
              ref.device if ref else chain.device(profile, role, cfg))
    before = None if direct else bench.snapshot(device)[0]

    def current(address):
        if ref:
            ref.check()
        if (path.stat().st_mtime_ns != generation
                or (direct and not wantrace._route_uses_wan(address, device))
                or (not direct and bench.snapshot(device)[0] != before)):
            raise ValueError(CHANGED)

    name = target(fields["target"]) if "target" in fields else bench.HOST if kind == "path-speed" else "1.1.1.1"
    if not name.replace(".", "").isdigit():
        current("1.1.1.1")
    address = _resolve(name, device)
    current(address)
    if kind == "path-ip":
        ip = diagnostics.external_ip(device)
        if ip and not show:
            ip = ".".join(ip.split(".")[:2]) + ".x.x"
        result = dict(ok=bool(ip), external_ip=ip)
    elif kind == "path-speed":
        result = _speed(device, address, fields["streams"], fields["mib"])
    elif kind == "path-ping":
        result = _latency(device, direct, name, address, fields["method"], fields["count"])
    else:
        result = wantrace.bound(dict(protocol="tcp", reached=False, hops=[]), device, address, 443, fields["hops"], show)
        if direct:
            result["ok"] = result["reached"]
        else:
            result["edge_replied"] = result.pop("reached")
            result["tls_ms"] = diagnostics.safe(_tls, device, address, name, ssl.create_default_context())
            result.update(ok=result["tls_ms"] is not None and bool(result["hops"]), proxy=True)
    current(address)
    if kind == "path-speed":
        reports.record_speed(profile, role, result, config.BASE)
    if show and kind in ("path-ping", "path-trace"):
        result["target"] = address
    return result


def run(kind, fields, progress=lambda message: None, *, show=False):
    validate(kind, fields)
    profile, role = fields["profile"], fields["role"]
    entry = _entry(profile)
    roles = chain.roles(chain.names(profile, entry[2]))
    if role not in (*roles, "wan", "all"):
        raise ValueError("В профиле нет такого канала.")
    order = (*roles, *(("wan",) if fields["direct"] else ())) if role == "all" else (role,)
    results = {}
    for i, current in enumerate(order, 1):
        progress(f"{i}/{len(order)} · {current}")
        try:
            results[current] = _one(kind, fields, current, entry, show)
        except (ValueError, RuntimeError, OSError, subprocess.SubprocessError, struct.error):
            results[current] = dict(ok=False, error="unavailable")
    return dict(ok=all(r["ok"] for r in results.values()), profile=profile, results=results)
