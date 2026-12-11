"""Opt-in tools on a named TUN; never allow a WAN fallback or arbitrary URL."""
import ipaddress
import secrets
import socket
import statistics
import struct
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor

from . import bench, config, monitor

CANDIDATES = (1280, 1380, 1400, 1420, 1500)


def name_for(role):
    if role not in config.ROLES:
        raise ValueError("Неизвестный канал.")
    return config.NAMES[config.ROLES.index(role)]


def external_ip(name):
    result = subprocess.run(["curl", "-q", "-4", "--interface", "if!" + name, "--noproxy", "*",
                             "--silent", "--max-time", "8", "--max-filesize", "4096",
                             "--fail", "https://1.1.1.1/cdn-cgi/trace"],
                            capture_output=True, timeout=10)
    if result.returncode or len(result.stdout) > 4096:
        return None
    for line in result.stdout.splitlines():
        if line.startswith(b"ip="):
            return str(ipaddress.IPv4Address(line[3:].decode("ascii")))
    return None


def dns_probe(name):
    # A real UDP DNS query, not the router's resolver or a DoH substitute.
    ident = secrets.randbelow(65536)
    question = b"\x07example\x03com\x00\x00\x01\x00\x01"
    query = struct.pack("!6H", ident, 0x0100, 1, 0, 0, 0) + question
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, name.encode() + b"\0")
        sock.settimeout(4)
        sock.connect(("1.1.1.1", 53))
        sock.send(query)
        answer = sock.recv(4096)
    if len(answer) < 12 + len(question):
        return False
    tid, flags, qd, an, _, _ = struct.unpack("!6H", answer[:12])
    return (tid == ident and bool(flags & 0x8000) and not flags & 0x020f
            and qd == 1 and an > 0 and answer[12:12+len(question)] == question)


def safe(fn, *args):
    try:
        return fn(*args)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def diagnose(role):
    name = name_for(role)
    identity, _ = bench.snapshot(name)
    with ThreadPoolExecutor(max_workers=3) as pool:
        jobs = [pool.submit(safe, f, name) for f in (monitor.probe, dns_probe, external_ip)]
        ms, dns, ip = [job.result() for job in jobs]
    if bench.snapshot(name)[0] != identity:
        raise ValueError("Туннель изменился во время диагностики.")
    return {"https_ms": ms, "udp_dns": dns is True, "external_ip": ip}


def upload(name, ip, mib):
    size = mib * bench.MIB
    start = time.monotonic()
    reply = subprocess.run(["curl", "-q", "-4", "--interface", "if!" + name, "--noproxy", "*",
                            "--resolve", "%s:443:%s" % (bench.HOST, ip), "--http1.1",
                            "--silent", "--max-time", "90", "--connect-timeout", "10",
                            "--header", "Content-Type: application/octet-stream", "--header", "Expect:",
                            "--data-binary", "@-", "--output", "/dev/null", "--max-filesize", "4096",
                            "--write-out", "%{http_code} %{size_upload}",
                            "https://%s/__up?bytes=%d" % (bench.HOST, size)],
                           input=b"\0" * size, capture_output=True, timeout=95)
    if reply.returncode or reply.stdout.split() != [b"200", str(size).encode()]:
        return None
    return round(size * 8 / max(time.monotonic() - start, .001) / 1e6, 2)


def speed(role, streams, mib):
    name = name_for(role)
    identity, _ = bench.snapshot(name)
    result = bench.run(role, streams, mib)
    upload_mib = min(mib, 16)
    result["upload_mib"] = upload_mib
    result["upload_mbps"] = safe(upload, name, result["target_ip"], upload_mib)
    if bench.snapshot(name)[0] != identity:
        raise ValueError("Туннель изменился во время замера.")
    return result


def state_for(role, generation):
    name = name_for(role)
    other = next(n for n in config.NAMES if n != name)
    state = config.read(config.RUN / "state.json", {})
    if (config.BASE / "config.json").stat().st_mtime_ns != generation:
        raise ValueError("Конфигурация изменилась. Подбор остановлен.")
    if state.get("generation") != generation or not 0 <= time.monotonic() - state.get("stamp", -100) <= 25:
        raise ValueError("Нет свежих данных монитора.")
    if state.get("active") != other or state.get("latency", {}).get(other) is None:
        raise ValueError("Подбор разрешён только на неактивном канале при исправном втором.")
    return state


def wait_candidate(role, generation, token, mtu, seconds=30):
    name = name_for(role)
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        state = state_for(role, generation)
        if state.get("mtu_test") == token and state.get("mtu_actual", {}).get(name) == mtu:
            if state.get("latency", {}).get(name) is not None:
                return state
        time.sleep(0.5)
    raise ValueError("Туннель не подтвердил новый MTU и HTTPS.")


def score(role, ip):
    name = name_for(role)
    identity, _ = bench.snapshot(name)
    rates = []
    for _ in range(2):
        start = time.monotonic()
        bench.download(name, ip, 4 * bench.MIB)
        elapsed = time.monotonic() - start
        if bench.snapshot(name)[0] != identity:
            raise ValueError("Туннель изменился во время замера.")
        rates.append(4 * bench.MIB * 8 / max(elapsed, .001) / 1e6)
    return round(statistics.median(rates), 2)


def recommend(rows, original):
    baseline = next((r for r in rows if r["mtu"] == original and r.get("mbps") is not None), None)
    if baseline is None:
        return original
    # UDP DNS success is a conservative filter, not an estimate of generic packet loss.
    eligible = [r for r in rows if r.get("mbps") is not None
                and r.get("udp_dns_ok", 0) >= baseline.get("udp_dns_ok", 0)]
    best = max(eligible, key=lambda r: r["mbps"])
    return best["mtu"] if best["mbps"] > baseline["mbps"] * 1.10 else original


def tune(role, progress=lambda message: None):
    """Never writes config.json; an expiring runtime override is restored even if panel dies."""
    name = name_for(role)
    path = config.BASE / "config.json"
    generation = path.stat().st_mtime_ns
    cfg = config.read(path)
    original = config.mtu_for(cfg, role)
    state_for(role, generation)
    candidates = [original] + [n for n in CANDIDATES if n != original]
    ip = config.resolve(bench.HOST)
    # The panel cannot write the controller's /run directory. Like the route
    # check, submit a short-lived request through its private data directory.
    override = config.BASE / "mtu-test.json"
    boot = monitor.boot_id()
    rows = []
    owned = set()
    try:
        for mtu in candidates:
            state_for(role, generation)
            progress("Проверяю MTU %d через %s…" % (mtu, name))
            token = secrets.token_hex(16)
            owned.add(token)
            try:
                config.save(override, dict(role=role, mtu=mtu, generation=generation, token=token,
                                           boot_id=boot, deadline=time.monotonic() + 235))
            except OSError:
                raise ValueError("Не удалось записать запрос подбора MTU. Проверьте права и место в /data.") from None
            try:
                state = wait_candidate(role, generation, token, mtu)
                dns_ok = sum(safe(dns_probe, name) is True for _ in range(3))
                state_for(role, generation)
                rate = score(role, ip)
                state_for(role, generation)
                rows.append(dict(mtu=mtu, mbps=rate, https_ms=state["latency"][name], udp_dns_ok=dns_ok))
            except ValueError:
                # A switch of the active channel or a concurrent edit aborts the whole run.
                state_for(role, generation)
                rows.append(dict(mtu=mtu, mbps=None))
    finally:
        if owned and config.read(override, {}).get("token") in owned:
            override.unlink(missing_ok=True)
    return {"original": original, "recommended": recommend(rows, original), "samples": rows,
            "note": "Сохранённый MTU не изменён. Дождитесь восстановления фактического MTU. "
                    "Учитываются HTTPS и три UDP DNS-запроса, но это не PMTU, не оценка общих потерь и не UDP throughput."}
