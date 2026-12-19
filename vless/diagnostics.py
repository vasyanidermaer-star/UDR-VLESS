"""Opt-in tools on a named TUN; never allow a WAN fallback or arbitrary URL."""
import fcntl
import http.client
import ipaddress
import secrets
import socket
import statistics
import struct
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import chain, bench, config, dnswire, monitor, profiles, restart, selftest, shared

CANDIDATES = (1280, 1380, 1400, 1420, 1500)


def name_for(role, profile="primary"):
    return chain.live_device(profile, role)


def locations(profile):
    if profile not in chain.SLOTS:
        raise ValueError("Неизвестный профиль VLESS.")
    if profile == "primary":
        return config.BASE / "config.json", config.RUN
    return config.BASE / profiles.REGISTRY, config.RUN / ("profile-" + profile)


def channel(role, profile="primary"):
    """Match the current named TUN, saved MTU and settings without exporting a link."""
    path, runtime = locations(profile)
    generation = path.stat().st_mtime_ns
    cfg = config.read(path) if profile == "primary" else profiles.read_registry(config.BASE).get(profile, {})
    if profile != "primary" and not cfg.get("enabled"):
        raise ValueError("Выбранный профиль VLESS не включён.")
    name = chain.device(profile, role, cfg)
    if name not in chain.names(profile, cfg):
        raise ValueError("В профиле нет такого канала.")
    state = config.read(runtime / "state.json", {})
    if (path.stat().st_mtime_ns != generation or state.get("generation") != generation
            or not 0 <= time.monotonic() - state.get("stamp", -100) <= 25):
        raise ValueError("Нет свежих данных монитора.")
    return cfg, state, generation, name


def speed_context(role, profile):
    if ref := shared.probe_ref(profile, role):
        digest, mtu, version = speed_context(ref.owner_role, "primary")
        ref.check()
        return chain.revision((digest, ref.owner_role)), mtu, (ref.generation, version, ref.pid)
    cfg, state, generation, name = channel(role, profile)
    mtu = chain.mtu_for(cfg, role)
    if state.get("mtu_test") or state.get("mtu_actual", {}).get(name) != mtu:
        raise ValueError("Дождитесь применения сохранённого MTU перед замером.")
    return chain.revision(cfg), mtu, generation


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


def _question():
    return struct.pack("!6H", secrets.randbelow(65536), 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00\x00\x01\x00\x01"


def _answer(query, answer):
    """Match the transaction and require an actual A record, not just a successful status."""
    try:
        if dnswire.validate_answer(query, answer) & 0x020f:
            return False
        count = struct.unpack_from("!H", answer, 6)[0]
        if not 1 <= count <= 128:
            return False
        (name, _, _), pos = dnswire.question(answer, True)
        found = False
        for _ in range(count):
            owner, kind, cls, _, start, pos = dnswire.rr_at(answer, pos)
            if owner == name and kind == 1 and cls == 1 and pos - start == 4:
                found = True
        return found
    except (ValueError, struct.error):
        return False


DOH_TEST_TYPES = (("A", 1), ("AAAA", 28), ("HTTPS", 65))
DOH_NOT_READY = "Дождитесь включения DoH, активного канала и подтверждения Kill Switch."
DOH_CHANGED = "Во время проверки DoH канал или настройки изменились. Повторите замер."


def _doh_target():
    from . import wan
    cfg, state, generation, _ = channel("main")
    active = state.get("active")
    d = dnswire.normalize(cfg.get("dns"))
    resolver = state.get("dns") or {}
    enabled = d["router"] or (d["intercept"] and d["intercept_target"] == "proxy")
    pid = state.get("pids", {}).get(active)
    if (not enabled or d["mode"] != "doh" or not active or active not in chain.names("primary", cfg)
            or active not in dnswire.TUN_IP or not pid or resolver.get("active") != active
            or resolver.get("error") or state.get("mtu_test") or wan.protection(state) is not True):
        raise ValueError(DOH_NOT_READY)
    return (active, d["primary"], d["primary_host"]), generation, pid


def _doh_sample(key, kind, pool, start):
    # A fixed name, type and destination. The caller cannot supply a URL or endpoint.
    msg = (secrets.token_bytes(2) + struct.pack("!5H", 0x0100, 1, 0, 0, 0)
           + b"\x09translate\x06google\x03com\x00" + struct.pack("!HH", kind, 1))
    start.wait(3)
    begin = time.monotonic()
    try:
        answer = dnswire.query_upstream(*key, msg, "doh", doh_pool=pool)
        # A domain may legitimately have no AAAA or HTTPS record. For A require
        # an actual public result for the question or its CNAME target.
        if dnswire.validate_answer(msg, answer) & 0x020f or kind == 1 and not dnswire.cloud_answers(answer):
            return None
        return max(1, round(1000 * (time.monotonic() - begin)))
    except (OSError, ValueError, struct.error, http.client.HTTPException):
        return None


def doh_test():
    """Three parallel DNS bursts using a private pool on the current VLESS TUN."""
    target = _doh_target()
    key = target[0]
    pool = dnswire.DoHPool()
    rounds = []
    try:
        # Match the controller's single initial TLS warm-up. Never consume a
        # socket belonging to an actual LAN client, even during a route change.
        pool.warm(*key)
        with ThreadPoolExecutor(3) as executor:
            for _ in range(3):
                if _doh_target() != target:
                    raise ValueError(DOH_CHANGED)
                before = pool.reused
                gate = threading.Barrier(3)
                jobs = {label: executor.submit(_doh_sample, key, kind, pool, gate)
                        for label, kind in DOH_TEST_TYPES}
                samples = {label: job.result() for label, job in jobs.items()}
                if _doh_target() != target:
                    raise ValueError(DOH_CHANGED)
                elapsed = max(samples.values()) if None not in samples.values() else None
                rounds.append(dict(samples=samples, max_ms=elapsed, reused=pool.reused - before))
    except threading.BrokenBarrierError:
        raise ValueError("Не удалось запустить параллельную проверку DoH.") from None
    finally:
        pool.close()
    return dict(ok=all(r["max_ms"] is not None for r in rounds), active=key[0],
                domain="translate.google.com", rounds=rounds, time=int(time.time()))


def dns_probe(name):
    query = _question()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, name.encode() + b"\0")
        sock.settimeout(4)
        sock.connect(("1.1.1.1", 53))
        sock.send(query)
        answer = sock.recv(4096)
    return _answer(query, answer)


def doh_probe(name):
    if not chain.allowed(name):
        raise ValueError("Неизвестный туннель.")
    query = _question()
    answer = _doh_request(name, query)
    return answer is not None and _answer(query, answer)


def _doh_request(name, query):
    """Caller supplies an already verified tunnel or explicitly selected WAN."""
    result = subprocess.run(["curl", "-q", "-4", "--silent", "--fail", "--interface", "if!" + name,
                             "--noproxy", "*", "--proto", "=https", "--connect-timeout", "3",
                             "--max-time", "6", "--max-filesize", "65535",
                             "--header", "Accept: application/dns-message",
                             "--header", "Content-Type: application/dns-message",
                             "--data-binary", "@-", "https://1.1.1.1/dns-query"],
                            input=query, capture_output=True, timeout=8)
    return result.stdout if not result.returncode and len(result.stdout) <= 65535 else None


def safe(fn, *args):
    try:
        return fn(*args)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def probe_fields(sample):
    """Allow only timings and known failure stages, in attempt order."""
    def duration(key):
        value = sample.get(key)
        return value if type(value) is int and 0 <= value < 2**64 else None

    stages = sample.get("failed_stages")
    return dict(https_ms=duration("https_ms"), https_total_ms=duration("https_total_ms"),
                failed_stages=[s for s in stages[:3] if isinstance(s, str) and s in selftest.STAGES]
                if isinstance(stages, list) else [])


def probe_details(name):
    """Use the physical channel's configured targets, including in manual diagnostics."""
    if chain.primary(name):
        cfg = config.read(config.BASE / "config.json", {})
    elif match := bench.PROFILE_TUN.fullmatch(name):
        cfg = profiles.read_registry(config.BASE).get(match[1], {})
    else:
        raise ValueError("Неизвестный туннель.")
    from . import quality
    target = quality.selection(cfg, config.checks(cfg)["check_target"])
    ms, stages, elapsed = monitor.timed_probe(name, target) if target else monitor.timed_probe(name)
    return probe_fields(dict(https_ms=ms, https_total_ms=elapsed, failed_stages=stages))


def diagnose(role, profile="primary"):
    if ref := shared.probe_ref(profile, role):
        result = diagnose(ref.owner_role)
        ref.check()
        return result
    name = name_for(role, profile)
    identity, _ = bench.snapshot(name)
    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = [pool.submit(safe, f, name) for f in (probe_details, dns_probe, doh_probe, external_ip)]
        probe, dns, doh, ip = [job.result() for job in jobs]
    if bench.snapshot(name)[0] != identity:
        raise ValueError("Туннель изменился во время диагностики.")
    cfg, state, generation, _ = channel(role, profile)
    if identity[2] != generation:
        raise ValueError("Туннель изменился во время диагностики.")
    mtu = state.get("mtu_actual", {}).get(name)
    return dict(**(probe or probe_fields({})), udp_dns=dns is True, doh=doh is True, external_ip=ip,
                mtu=mtu, mtu_ok=mtu == chain.mtu_for(cfg, role))


def upload(name, ip, mib, timeout=90):
    size = mib * bench.MIB
    start = time.monotonic()
    reply = subprocess.run(["curl", "-q", "-4", "--interface", "if!" + name, "--noproxy", "*",
                            "--resolve", "%s:443:%s" % (bench.HOST, ip), "--http1.1",
                            "--silent", "--max-time", str(timeout), "--connect-timeout", "10",
                            "--header", "Content-Type: application/octet-stream", "--header", "Expect:",
                            "--data-binary", "@-", "--output", "/dev/null", "--max-filesize", "4096",
                            "--write-out", "%{http_code} %{size_upload}",
                            "https://%s/__up?bytes=%d" % (bench.HOST, size)],
                           input=b"\0" * size, capture_output=True, timeout=timeout + 5)
    if reply.returncode or reply.stdout.split() != [b"200", str(size).encode()]:
        return None
    return round(size * 8 / max(time.monotonic() - start, .001) / 1e6, 2)


def speed(role, streams, mib, profile="primary"):
    if ref := shared.probe_ref(profile, role):
        result = speed(ref.owner_role, streams, mib)
        ref.check()
        return result
    name = name_for(role, profile)
    identity, _ = bench.snapshot(name)
    result = bench.run(role, streams, mib, profile=None if profile == "primary" else profile)
    upload_mib = min(mib, 16)
    result["upload_mib"] = upload_mib
    result["upload_mbps"] = safe(upload, name, result["target_ip"], upload_mib)
    if bench.snapshot(name)[0] != identity:
        raise ValueError("Туннель изменился во время замера.")
    return result


def state_for(role, generation, profile="primary", *, active=None):
    if not restart.independent(profile, role, config.BASE):
        raise ValueError("Канал используется общим маршрутом. Подбор MTU отменён.")
    cfg, state, current, name = channel(role, profile)
    if current != generation:
        raise ValueError("Конфигурация изменилась. Подбор остановлен.")
    other = state.get("active")
    if (other == name or other not in chain.names(profile, cfg) or state.get("pbr_ok") is not True
            or state.get("latency", {}).get(other) is None or active is not None and other != active):
        raise ValueError("Подбор возможен, пока выбран другой исправный канал и его маршрут подтверждён.")
    return state


def wait_candidate(role, generation, token, mtu, seconds=30, *, profile="primary", active=None):
    name = name_for(role, profile)
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        state = state_for(role, generation, profile, active=active)
        if state.get("mtu_test") == token and state.get("mtu_actual", {}).get(name) == mtu:
            if state.get("latency", {}).get(name) is not None:
                return state
        time.sleep(0.5)
    raise ValueError("Туннель не подтвердил новый MTU и HTTPS.")


def score(role, ip, profile="primary"):
    name = name_for(role, profile)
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


def tune(role, progress=lambda message: None, *, profile="primary"):
    """Serialize panel and SSH trials for this profile, allow restoration on interruption."""
    from .backup import _lock

    override = monitor.mtu_request(config.BASE, profile)
    with _lock(config.BASE / "install.lock", fcntl.LOCK_SH), _lock(override.with_suffix(".lock"), fcntl.LOCK_EX):
        return _tune(role, progress, profile, override)


def _tune(role, progress, profile, override):
    name = name_for(role, profile)
    path, _ = locations(profile)
    generation = path.stat().st_mtime_ns
    cfg = config.read(path) if profile == "primary" else profiles.read_registry(config.BASE).get(profile, {})
    original = chain.mtu_for(cfg, role)
    initial = state_for(role, generation, profile)
    active = initial.get("active")
    if initial.get("mtu_test"):
        raise ValueError("Дождитесь завершения предыдущего подбора MTU.")

    def check():
        return state_for(role, generation, profile, active=active)

    candidates = [original] + [n for n in CANDIDATES if n != original]
    ip = config.resolve(bench.HOST)
    # The panel cannot write the controller's /run directory. Like the route
    # check, submit a short-lived request through its private data directory.
    boot = monitor.boot_id()
    rows = []
    owned = set()
    try:
        for mtu in candidates:
            check()
            progress("Проверяю MTU %d через %s…" % (mtu, name))
            token = secrets.token_hex(16)
            owned.add(token)
            try:
                config.save(override, dict(profile=profile, active=active, role=role, mtu=mtu,
                                           generation=generation, token=token,
                                           boot_id=boot, deadline=time.monotonic() + 235))
            except OSError:
                raise ValueError("Не удалось записать запрос подбора MTU. Проверьте права и место в /data.") from None
            try:
                state = wait_candidate(role, generation, token, mtu, profile=profile, active=active)
                dns_ok = sum(safe(dns_probe, name) is True for _ in range(3))
                check()
                rate = score(role, ip, profile)
                final = check()
                if active and (final.get("mtu_test") != token or final.get("mtu_actual", {}).get(name) != mtu):
                    raise ValueError("Срок временного MTU истёк.")
                rows.append(dict(mtu=mtu, mbps=rate, https_ms=state["latency"][name], udp_dns_ok=dns_ok))
            except ValueError:
                # A switch of the active channel or a concurrent edit aborts the whole run.
                check()
                rows.append(dict(mtu=mtu, mbps=None))
    finally:
        if owned and config.read(override, {}).get("token") in owned:
            override.unlink(missing_ok=True)
    return {"original": original, "recommended": recommend(rows, original), "samples": rows,
            "note": "Сохранённый MTU не изменён. Дождитесь восстановления фактического MTU. "
                    "Учитываются HTTPS и три UDP DNS-запроса, но это не PMTU, не оценка общих потерь и не UDP throughput."}
