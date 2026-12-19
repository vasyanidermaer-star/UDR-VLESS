"""Small opt-in connection tests. Only fixed HTTPS services or a verified WAN route."""
import ipaddress
import math
import os
import re
import socket
import statistics
import subprocess
import time

from . import bench, chain, config, diagnostics, pbr, profiles, shared, wantrace

SITE = "translate.google.com"
MAX_PAGE = 2 * bench.MIB


def _selection(role, profile):
    """Resolve 'active' once. Never substitute WAN or another tunnel."""
    if ref := shared.probe_ref(profile, role):
        return ref.role, ref.device, ref
    if role == "active":
        cfg, state, _, _ = diagnostics.channel("main", profile)
        role = chain.role_for(chain.names(profile, cfg), state.get("active"))
        if not role or state.get("pbr_ok") is not True:
            raise ValueError("Нет подтверждённого активного канала VLESS.")
    return role, chain.live_device(profile, role), None


def selected(role, profile):
    return _selection(role, profile)[:2]


def _identity(name, previous):
    if bench.snapshot(name)[0] != previous:
        raise ValueError("Во время теста изменился процесс Xray или профиль.")


def ip(role, profile, show=False):
    role, name, ref = _selection(role, profile)
    before, _ = bench.snapshot(name)
    address = diagnostics.safe(diagnostics.external_ip, name)
    _identity(name, before)
    if ref:
        ref.check()
    if address and not show:
        address = ".".join(address.split(".")[:2]) + ".x.x"
    return dict(ok=bool(address), profile=profile, role=role, external_ip=address)


def _icmp(wan, address="1.1.1.1"):
    job = subprocess.run(["ping", "-n", "-4", "-I", wan, "-c", "1", "-W", "3", address],
                         env={**os.environ, "LC_ALL": "C"}, timeout=5, capture_output=True)
    found = re.search(rb"\btime[=<]([0-9]{1,5}(?:\.[0-9]{1,6})?)\s*ms\b", job.stdout)
    if not job.returncode and found:
        return max(.1, round(float(found[1]), 1))


def _tcp(wan, address="1.1.1.1"):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, wan.encode("ascii") + b"\0")
        sock.settimeout(4)
        start = time.monotonic()
        sock.connect((address, 443))
        return max(1, round(1000 * (time.monotonic() - start)))


def ping(role, profile, count=3):
    config.integer(count, 1, 10, "Число проб")
    samples, attempts = [], []
    if role == "wan":
        path, _ = diagnostics.locations(profile)
        cfg = config.read(path) if profile == "primary" else profiles.read_registry(config.BASE).get(profile, {})
        if profile != "primary" and not cfg.get("enabled"):
            raise ValueError("Профиль VLESS не включён.")
        name = pbr._validate(cfg)["wan"]
        if not wantrace._route_uses_wan("1.1.1.1", name):
            raise ValueError("Не удалось подтвердить маршрут WAN.")
        first = diagnostics.safe(_icmp, name)
        method = "icmp" if first is not None else "tcp_connect"
        if first is not None:
            samples.append(first)
    else:
        role, name, ref = _selection(role, profile)
        before, _ = bench.snapshot(name)
        method = "https"
    for _ in range(count - len(samples)):
        if role == "wan":
            samples.append(diagnostics.safe(_icmp if method == "icmp" else _tcp, name))
        else:
            details = diagnostics.probe_details(name)
            attempts.append(details)
            samples.append(details["https_ms"])
            _identity(name, before)
            if ref:
                ref.check()
    good = [ms for ms in samples if ms is not None]
    detail = {}
    if attempts:
        elapsed = [a["https_total_ms"] for a in attempts]
        detail = dict(samples_total_ms=elapsed, failed_stages=[a["failed_stages"] for a in attempts],
                      median_total_ms=statistics.median(elapsed),
                      fallbacks=sum(1 for a in attempts if a["failed_stages"] and a["https_ms"] is not None))
    return dict(profile=profile, role=role, method=method, samples_ms=samples, **detail,
                ok=len(good) == count, received=len(good),
                median_ms=statistics.median(good) if good else None,
                failed_pct=round(100 * (count - len(good)) / count, 1))


def _page(name, address):
    if not chain.allowed(name):
        raise ValueError("Неизвестный интерфейс VLESS.")
    fields = ("%{http_code} %{time_connect} %{time_appconnect} %{time_starttransfer} "
              "%{time_total} %{size_download} %{http_version}")
    command = ["curl", "-q", "-4", "--interface", "if!" + name, "--noproxy", "*",
               "--resolve", SITE + ":443:" + address, "--compressed",
               "--max-filesize", str(MAX_PAGE), "--max-time", "15", "--connect-timeout", "7",
               "--silent", "--output", "/dev/null", "--write-out", fields, "https://" + SITE + "/"]
    try:
        job = subprocess.run(command, timeout=18, capture_output=True)
        status, tcp, tls, first, total, size, version = job.stdout.split()
        times = tuple(map(float, (tcp, tls, first, total)))
        status, size = int(status), int(size)
        if (not all(math.isfinite(t) and 0 <= t <= 20 for t in times)
                or (status and not 100 <= status <= 599) or not 0 <= size <= MAX_PAGE
                or version not in (b"0", b"1", b"1.0", b"1.1", b"2", b"3")):
            raise ValueError
        ok = not job.returncode and status == 200 and size > 0
        result = dict(ok=ok, http=status or None, bytes=size, protocol=version.decode())
        if job.returncode:
            result["error"] = "timeout" if job.returncode == 28 else "request_failed"
        if ok:
            if tuple(sorted(times)) != times:
                raise ValueError
            result.update(zip(("connect_ms", "tls_ms", "first_byte_ms", "total_ms"),
                              (round(t * 1000) for t in times)))
        return result
    except subprocess.TimeoutExpired:
        return dict(ok=False, error="timeout")
    except (OSError, ValueError):
        return dict(ok=False, error="invalid_result")


def _translate_address():
    start = time.monotonic()
    address = config.resolve(SITE)
    resolution = round(1000 * (time.monotonic() - start))
    if not ipaddress.IPv4Address(address).is_global:
        raise ValueError("DNS не вернул публичный IPv4 для Google Переводчика.")
    return address, resolution


def _translate_summary(samples):
    good = [sample for sample in samples if sample["ok"]]
    median = {key: statistics.median(row[key] for row in good) if good else None
              for key in ("connect_ms", "tls_ms", "first_byte_ms", "total_ms")}
    return dict(ok=len(good) == len(samples), received=len(good), median=median, samples=samples)


def translate(role, profile, count=3):
    config.integer(count, 1, 5, "Число загрузок")
    role, name, ref = _selection(role, profile)
    before, _ = bench.snapshot(name)
    address, resolution = _translate_address()
    samples = []
    for _ in range(count):
        samples.append(_page(name, address))
        _identity(name, before)
        if ref:
            ref.check()
    return dict(profile=profile, role=role, target=SITE, dns_ms=resolution, **_translate_summary(samples))


def _comparison_channel(role, profile):
    """Bind the role to a single process, including both generations for a shared TUN."""
    current, name, ref = _selection(role, profile)
    if ref is None:
        _, state, generation, device = diagnostics.channel(current, profile)
        if (name != device or state.get("mtu_test") or state.get("trial_device")
                or state.get("vision_pending")):
            raise ValueError("Дождитесь применения настроек канала и повторите сравнение.")
    else:
        generation = ref.owner_generation
    identity, _ = bench.snapshot(name)
    if identity[2] != generation or (ref and ref.pid != identity[0]):
        raise ValueError("Канал изменился. Повторите сравнение.")
    return current, name, ref, identity


def compare_translate(role, other, profile, count=4):
    """Alternate two VLESS paths to the same address. Never change the active route."""
    config.integer(count, 1, 5, "Число пар")
    if (profile not in chain.SLOTS or role not in ("active", *chain.ROLES)
            or other not in chain.ROLES or role == other):
        raise ValueError("Выберите два разных канала VLESS одного профиля.")

    def snapshot():
        return tuple(_comparison_channel(key, profile) for key in (role, other))

    channels = snapshot()
    left, right = (channel[0] for channel in channels)
    if left == right or channels[0][1] == channels[1][1]:
        raise ValueError("Выберите два разных канала VLESS одного профиля.")
    address, resolution = _translate_address()
    samples = {left: [], right: []}
    for i in range(count):
        for key, name, _, _ in (channels[::-1] if i % 2 else channels):
            # Reject changes even to the idle peer between requests. A result
            # from before a role change must never describe the new pair.
            if snapshot() != channels:
                raise ValueError("Канал изменился. Повторите сравнение.")
            samples[key].append(_page(name, address))
    if snapshot() != channels:
        raise ValueError("Канал изменился. Повторите сравнение.")
    pairs = [(a, b) for a, b in zip(samples[left], samples[right]) if a["ok"] and b["ok"]]
    difference = {key: statistics.median(a[key] - b[key] for a, b in pairs) if pairs else None
                  for key in ("first_byte_ms", "total_ms")}
    return dict(ok=len(pairs) == count, profile=profile, role=left, other=right, target=SITE,
                dns_ms=resolution, rounds=count, pairs=len(pairs), first_minus_second=difference,
                results={key: _translate_summary(rows) for key, rows in samples.items()})
