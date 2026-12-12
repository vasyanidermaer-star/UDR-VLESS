"""One supervisor, two Xray processes. All decisions are based on end-to-end HTTPS."""
import functools
import ipaddress
import os
import re
import signal
import shutil
import socket
import ssl
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit

from . import pbr, telemetry, dns as dns_control, routing, routecheck, priority, profile_control, profiles, subscriptions
from .config import BASE, RUN, NAMES, TUN_IP, read, save, render, resolve, settings, mtu_for, preference, latency_limit

MAIN, BACKUP = NAMES
INTERVAL = 5
FAILS = 3
TARGETS = ("https://1.1.1.1/cdn-cgi/trace", "https://8.8.8.8/")


class Failover:
    def __init__(self, names=NAMES):
        self.names = names
        self.active = None
        self.failed = 0
        self.degraded = 0
        self.healthy_since = None
        self.reason = None

    def reset_quality(self):
        self.degraded = 0
        self.healthy_since = None

    def choose(self, latency, now, recover, preferred=MAIN, *, limit=0, trial=False):
        main, backup = self.names
        first, second = (backup, main) if preferred == backup else (main, backup)
        first_ok = latency[first] is not None
        second_ok = latency[second] is not None
        # A separate recovery threshold keeps a borderline channel from flapping.
        recovery_limit = limit * 4 // 5
        first_good = first_ok and (not limit or (not trial and latency[first] <= recovery_limit))
        if not first_good:
            self.healthy_since = None
        elif self.healthy_since is None:
            self.healthy_since = now

        self.reason = None
        if self.active is None:
            self.active = first if first_ok else second if second_ok else None
            self.reason = "available"
            return self.active

        other = second if self.active == first else first
        current_ms, other_ms = latency[self.active], latency[other]
        self.failed = self.failed + 1 if current_ms is None else 0
        quality_bad = (limit and not trial and other_ms is not None and other_ms <= recovery_limit
                       and (current_ms is None or current_ms > limit))
        self.degraded = self.degraded + 1 if quality_bad else 0
        if self.failed >= FAILS:
            self.active = other if other_ms is not None else None
            self.reason = "unavailable"
        elif self.degraded >= FAILS:
            self.active = other
            self.reason = "quality"
        elif self.active == second and first_good and now - self.healthy_since >= recover:
            self.active = first
            self.reason = "preferred"
        if self.reason:
            self.failed = self.degraded = 0
        return self.active


@functools.lru_cache(maxsize=1)
def _tls():
    # Share the CA store between probes, but always check a new TCP/TLS session.
    return ssl.create_default_context()


class _ProbeError(OSError):
    def __init__(self, stage):
        super().__init__(stage)
        self.stage = stage


def https_status(name, url, timeout=2):
    """Check a literal IPv4 destination on this TUN only. No proxy, DNS or redirects."""
    target = urlsplit(url)
    ip = str(ipaddress.IPv4Address(target.hostname))
    if (name not in NAMES and not re.fullmatch(r"vlr[1-8][mb]", name)
            or target.scheme != "https" or target.port is not None):
        raise ValueError("Проверьте интерфейс и адрес проверки.")
    deadline = time.monotonic() + timeout

    def remaining():
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("HTTPS timeout")
        return left

    request = ("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (target.path or "/", ip)).encode("ascii")
    stage = "tun_socket"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, name.encode("ascii") + b"\0")
            stage = "tcp_connect"
            sock.settimeout(remaining())
            sock.connect((ip, 443))
            stage = "tls_handshake"
            sock.settimeout(remaining())
            with _tls().wrap_socket(sock, server_hostname=ip) as conn:
                stage = "http_exchange"
                conn.settimeout(remaining())
                conn.sendall(request)
                header = bytearray()
                while b"\r\n" not in header:
                    if len(header) >= 4096:
                        return False
                    conn.settimeout(remaining())
                    chunk = conn.recv(4096 - len(header))
                    if not chunk:
                        return False
                    header.extend(chunk)
                return bool(re.match(rb"HTTP/1\.[01] [234][0-9]{2}(?: |\r\n)", header))
    except ssl.SSLCertVerificationError:
        raise _ProbeError("tls_certificate") from None
    except OSError:
        raise _ProbeError(stage) from None


def probe_result(name):
    failures = []
    for url in TARGETS:
        start = time.monotonic()
        try:
            if https_status(name, url):
                return max(1, round((time.monotonic() - start) * 1000)), failures
        except _ProbeError as error:
            failures.append(error.stage)
        except (OSError, ValueError):
            failures.append("probe_unknown")
        else:
            failures.append("http_status")
    return None, failures


def probe(name):
    return probe_result(name)[0]


class Tunnel:
    def __init__(self, name, runtime=RUN, address=None):
        self.name = name
        self.runtime = runtime
        self.address = address or TUN_IP[name]
        self.child = self.config = None
        self.dev = Path("/sys/class/net") / name

    def close(self):
        if self.child and self.child.poll() is None:
            self.child.terminate()
            try:
                self.child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.child.kill()
                self.child.wait()
        self.child = self.config = None

    def ensure(self, config):
        if (self.child and self.child.poll() is None and config == self.config
                and self.dev.exists() and (self.dev / "flags").exists()
                and int((self.dev / "flags").read_text().strip(), 16) & 1):
            return
        self.close()
        if self.dev.exists():
            raise RuntimeError(self.name + " уже занят. Чужой интерфейс не изменён.")
        path = self.runtime / (self.name + ".json")
        save(path, config)
        self.child = subprocess.Popen([str(BASE / "xray"), "run", "-c", str(path)],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                      stdin=subprocess.DEVNULL)
        try:
            for _ in range(40):
                if self.child.poll() is not None:
                    raise RuntimeError(self.name + " не запустился. Проверьте Xray и /dev/net/tun.")
                if self.dev.exists():
                    break
                time.sleep(.1)
            else:
                raise RuntimeError("Нет интерфейса " + self.name)
            mtu = config["inbounds"][0]["settings"]["mtu"]
            for args in (["ip", "-4", "addr", "replace", self.address + "/32", "dev", self.name],
                         ["ip", "link", "set", "dev", self.name, "mtu", str(mtu), "up"],
                         ["sysctl", "-qw", "net.ipv4.conf.%s.rp_filter=0" % self.name]):
                subprocess.run(args, check=True, timeout=4)
            self.config = config
        except Exception:
            self.close()
            raise

    def actual_mtu(self):
        if not self.child or self.child.poll() is not None:
            return None
        try:
            return int((self.dev / "mtu").read_text().strip())
        except (OSError, ValueError):
            return None

    def measure(self, config):
        try:
            self.ensure(config)
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            print(self.name, "не удалось поднять TUN.", exc, flush=True)
            return None, ["tunnel_setup"]
        return probe_result(self.name)


def refresh(servers, ips):
    # A DNS outage shouldn't take down either already configured tunnel.
    result = list(ips)
    for i, srv in enumerate(servers):
        try:
            result[i] = resolve(srv["host"])
        except ValueError:
            continue
    if result[0] == result[1]:
        print("DNS вернул один IP для двух серверов. Сохраняю прежнюю пару.", flush=True)
        return ips
    return result


def updated_ips(cfg, candidate, ips):
    """Adopt changed URLs and preflight IPs, keeping other live DNS results."""
    kept = [candidate["ips"][i] if cfg[role] != candidate[role] or
            cfg["ips"][i] != candidate["ips"][i] else ips[i]
            for i, role in enumerate(("main", "backup"))]
    return kept if kept[0] != kept[1] else candidate["ips"]


def boot_id():
    """A monotonic deadline from a previous boot must never become valid again."""
    value = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value):
        raise ValueError("Не удалось определить текущую загрузку UDR.")
    return value


def transient_config(cfg, generation, active):
    """Only the inactive TUN can receive a temporary, expiring MTU override."""
    try:
        job = read(BASE / "mtu-test.json", {})
        role = job.get("role")
        if (role not in ("main", "backup") or job.get("generation") != generation
                or type(job.get("deadline")) not in (int, float)
                or not 0 < job["deadline"] - time.monotonic() <= 240
                or not isinstance(job.get("token"), str)
                or not re.fullmatch(r"[0-9a-f]{32}", job["token"])
                or job.get("boot_id") != boot_id()):
            return cfg, None
        name, other = (MAIN, BACKUP) if role == "main" else (BACKUP, MAIN)
        if active != other:
            return cfg, None
        candidate = dict(cfg, **{"mtu_" + role: job.get("mtu")})
        mtu_for(candidate, role)
        return candidate, job["token"]
    except (OSError, ValueError, TypeError, AttributeError, RecursionError, OverflowError):
        return cfg, None


def run(profile=None):
    os.umask(0o077)
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    primary = profile is None
    names, addresses = (NAMES, TUN_IP) if primary else profiles.layout(profile)
    main, backup = names
    runtime = RUN if primary else RUN / ("profile-" + profile)
    runtime.mkdir(mode=0o700, parents=True, exist_ok=True)
    workers = profiles.Workers() if primary else None
    if primary:
        from . import backup_remote, backup_schedule

        inspector = threading.Thread(target=routecheck.serve_requests, args=(stop,), daemon=True)
        inspector.start()
        threading.Thread(target=profile_control.serve, args=(stop,), daemon=True).start()
        threading.Thread(target=subscriptions.run_refreshes, args=(stop,), daemon=True).start()
        threading.Thread(target=backup_schedule.run_scheduled, args=(stop, BASE, RUN), daemon=True).start()
        threading.Thread(target=backup_remote.run_scheduled, args=(stop, BASE, RUN), daemon=True).start()
    path = BASE / ("config.json" if primary else profiles.REGISTRY)
    tunnels = {name: Tunnel(name, runtime, addresses[name]) for name in names}
    generation = cfg = last_active = last_error = None
    dns = pending = None
    policy = Failover(names)
    previous_priority = None
    priority_applied = False
    sampler = telemetry.Sampler(names)
    route_manager = routing.Manager() if primary else None
    dns_manager = (dns_control.Manager(learn=route_manager.learn, use_ali=route_manager.use_ali)
                   if primary else None)
    if dns_manager:
        threading.Thread(target=dns_manager.warm_doh, args=(stop,), daemon=True).start()
    history = []
    ips = []
    failed = dict.fromkeys(names, 0)
    worker_error = None
    with ThreadPoolExecutor(max_workers=3) as pool:
        try:
            while not stop.is_set():
                start = time.monotonic()
                if workers:
                    try:
                        workers.refresh()
                        worker_error = None
                    except (OSError, ValueError, RuntimeError) as exc:
                        if str(exc) != worker_error:
                            worker_error = str(exc)
                            print("PBR profiles:", worker_error, flush=True)
                version = path.stat().st_mtime_ns
                if version != generation:
                    # A replacement is a complete snapshot. Never load URLs from
                    # two different generations in the same pair.
                    candidate = read(path) if primary else profiles.read_registry(BASE).get(profile)
                    if candidate is None:
                        break
                    if path.stat().st_mtime_ns != version:
                        continue
                    if cfg and cfg.get("main") and candidate.get("main"):
                        edits = [k for k in ("main", "backup") if cfg[k] != candidate[k]]
                        changed = [k for k in ("main", "backup")
                                   if k in edits or mtu_for(cfg, k) != mtu_for(candidate, k)]
                        if preference(cfg) != preference(candidate):
                            policy = Failover(names)
                        elif changed or latency_limit(cfg) != latency_limit(candidate):
                            policy.reset_quality()
                            if any(policy.active == n and k in changed for k, n in zip(("main", "backup"), names)):
                                policy = Failover(names)
                        ips = updated_ips(cfg, candidate, ips)
                    else:
                        ips = candidate.get("ips", [])
                    cfg, generation = candidate, version
                    if not primary and not cfg.get("enabled"):
                        policy = Failover(names)
                        for tunnel in tunnels.values():
                            tunnel.close()
                    if cfg.get("main"):
                        servers = settings(cfg)
                    dns, pending = start + 300, None
                    failed = dict.fromkeys(names, 0)
                    if last_active is None:
                        try:
                            pbr.reconcile(cfg, None, names)
                        except RuntimeError as exc:
                            print("PBR ещё не готов.", exc, flush=True)
                    # Refresh endpoint exclusions before starting/restarting Xray.
                    if dns_manager:
                        dns_manager.reconcile(cfg, last_active, ips)
                latency = dict.fromkeys(names)
                probe_failures = {}
                test_token = None
                if cfg.get("main") and (primary or cfg.get("enabled")):
                    if pending is not None and pending.done():
                        ips, pending = pending.result(), None
                        if dns_manager:
                            dns_manager.reconcile(cfg, last_active, ips)
                    if start >= dns and pending is None:
                        pending = pool.submit(refresh, servers, ips)
                        dns = start + 300
                    if dns_manager:
                        dns_manager.protect_endpoints(ips)
                    effective, test_token = transient_config(cfg, generation, last_active) if primary else (cfg, None)
                    configs = render(effective, ips, names)
                    jobs = {n: pool.submit(tunnels[n].measure, configs[n]) for n in names}
                    for name, job in jobs.items():
                        latency[name], probe_failures[name] = job.result()
                    for n in names:
                        failed[n] = failed[n] + 1 if latency[n] is None else 0
                        if failed[n] >= 12:
                            tunnels[n].close()
                            failed[n] = 0
                            dns = 0
                if stop.is_set():
                    break
                now = time.monotonic()
                temporary = priority.current(runtime, generation, now)
                if test_token is not None and temporary != previous_priority:
                    temporary = None
                if temporary != previous_priority:
                    policy.reset_quality()
                    previous_priority = temporary
                    priority_applied = False
                preferred = preference(cfg)
                role = temporary["role"] if temporary else preferred
                preferred_name = backup if role == "backup" else main
                apply_now = (temporary is not None and not priority_applied and test_token is None
                             and latency[preferred_name] is not None)
                active = policy.choose(latency, now, 0 if apply_now else cfg["recover"], preferred_name,
                                       limit=0 if temporary else latency_limit(cfg), trial=test_token is not None)
                if apply_now and active == preferred_name:
                    priority_applied = True
                    if policy.reason in ("preferred", "available"):
                        policy.reason = "temporary"
                pbr_ok = True
                try:
                    pbr.reconcile(cfg, active, names)
                    last_error = None
                except RuntimeError as exc:
                    active = None
                    pbr_ok = False
                    if last_error != str(exc):
                        print("Ошибка PBR.", exc, flush=True)
                        last_error = str(exc)
                    try:
                        pbr.reconcile(cfg, None, names)
                    except RuntimeError:
                        pass
                if primary:
                    route_manager.reconcile(cfg, active, ips, pbr_ok=pbr_ok)
                    dns_manager.reconcile(cfg, active, ips)
                if active != last_active:
                    if last_active and shutil.which("conntrack"):
                        # Evict only NAT state belonging to the previous TUN.
                        try:
                            subprocess.run(["conntrack", "-D", "-q", addresses[last_active]],
                                           capture_output=True, timeout=3)
                        except (OSError, subprocess.TimeoutExpired):
                            pass
                    print("Активный канал", active or "отсутствует", flush=True)
                    history.append({"time": int(time.time()), "from": last_active, "to": active,
                                    "preferred": role,
                                    "reason": (policy.reason or "routing") if pbr_ok else "routing"})
                    history = history[-50:]
                    last_active = active
                pids = {n: t.child.pid for n, t in tunnels.items() if t.child and t.child.poll() is None}
                save(runtime / "state.json", {"active": active, "latency": latency,
                                         "probe_failures": probe_failures, "pbr_ok": pbr_ok,
                                         "pids": pids, "history": history,
                                         "mtu_actual": {n: t.actual_mtu() for n, t in tunnels.items()},
                                         "telemetry": sampler.sample(pids), "mtu_test": test_token,
                                         "temporary_priority": temporary,
                                         "dns": dns_manager.status() if primary else None,
                                         "routing": route_manager.status() if primary else None,
                                         "stamp": time.monotonic(), "generation": generation})
                stop.wait(max(0.1, INTERVAL - (time.monotonic() - start)))
        finally:
            stop.set()
            if workers:
                workers.close()
            if dns_manager:
                dns_manager.close()
            # Existing routing guards stay in place; closing both TUNs and
            # the PBR blackhole prevents forced traffic using the WAN.
            if cfg:
                try:
                    pbr.reconcile(cfg, None, names)
                except RuntimeError as exc:
                    print("Не удалось проверить блокировку PBR.", exc, flush=True)
            for tunnel in tunnels.values():
                tunnel.close()
            (runtime / "state.json").unlink(missing_ok=True)
