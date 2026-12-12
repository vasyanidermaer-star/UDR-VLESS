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

from . import pbr, telemetry, dns as dns_control, routing, routecheck
from .config import BASE, RUN, NAMES, TUN_IP, read, save, render, resolve, settings, mtu_for, preference

MAIN, BACKUP = NAMES
INTERVAL = 5
FAILS = 3
TARGETS = ("https://1.1.1.1/cdn-cgi/trace", "https://8.8.8.8/")


class Failover:
    def __init__(self):
        self.active = None
        self.failed = 0
        self.healthy_since = None

    def choose(self, main_ok, backup_ok, now, recover, preferred=MAIN):
        # The manual preference changes priority, not the kill switch.
        first, second = (BACKUP, MAIN) if preferred == BACKUP else (MAIN, BACKUP)
        first_ok, second_ok = (backup_ok, main_ok) if first == BACKUP else (main_ok, backup_ok)
        if not first_ok:
            self.healthy_since = None
        elif self.healthy_since is None:
            self.healthy_since = now
        if self.active is None:
            self.active = first if first_ok else second if second_ok else None
        elif self.active == first:
            self.failed = 0 if first_ok else self.failed + 1
            if self.failed >= FAILS:
                self.active = second if second_ok else None
        else:
            self.failed = 0 if second_ok else self.failed + 1
            if self.failed >= FAILS:
                self.active = first if first_ok else None
            elif first_ok and now - self.healthy_since >= recover:
                self.active = first
                self.failed = 0
        if self.failed >= FAILS or (self.active == first and first_ok):
            self.failed = 0
        return self.active


@functools.lru_cache(maxsize=1)
def _tls():
    # Share the CA store between probes, but always check a new TCP/TLS session.
    return ssl.create_default_context()


def https_status(name, url, timeout=2):
    """Check a literal IPv4 destination on this TUN only. No proxy, DNS or redirects."""
    target = urlsplit(url)
    ip = str(ipaddress.IPv4Address(target.hostname))
    if name not in NAMES or target.scheme != "https" or target.port is not None:
        raise ValueError("Проверьте интерфейс и адрес проверки.")
    deadline = time.monotonic() + timeout

    def remaining():
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("HTTPS timeout")
        return left

    request = ("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (target.path or "/", ip)).encode("ascii")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, name.encode("ascii") + b"\0")
        sock.settimeout(remaining())
        sock.connect((ip, 443))
        sock.settimeout(remaining())
        with _tls().wrap_socket(sock, server_hostname=ip) as conn:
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


def probe(name):
    for url in TARGETS:
        start = time.monotonic()
        try:
            if https_status(name, url):
                return max(1, round((time.monotonic() - start) * 1000))
        except (OSError, ValueError):
            continue
    return None


class Tunnel:
    def __init__(self, name):
        self.name = name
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
        path = RUN / (self.name + ".json")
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
            for args in (["ip", "-4", "addr", "replace", TUN_IP[self.name] + "/32", "dev", self.name],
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
            return probe(self.name)
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            print(self.name, "не удалось поднять TUN.", exc, flush=True)
            return None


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


def run():
    os.umask(0o077)
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    RUN.mkdir(mode=0o700, parents=True, exist_ok=True)
    inspector = threading.Thread(target=routecheck.serve_requests, args=(stop,), daemon=True)
    inspector.start()
    path = BASE / "config.json"
    tunnels = {n: Tunnel(n) for n in NAMES}
    generation = cfg = last_active = last_error = None
    dns = pending = None
    policy = Failover()
    sampler = telemetry.Sampler()
    route_manager = routing.Manager()
    dns_manager = dns_control.Manager(learn=route_manager.learn, use_ali=route_manager.use_ali)
    history = []
    ips = []
    failed = {name: 0 for name in NAMES}
    with ThreadPoolExecutor(max_workers=3) as pool:
        try:
            while not stop.is_set():
                start = time.monotonic()
                version = path.stat().st_mtime_ns
                if version != generation:
                    # A replacement is a complete snapshot. Never load URLs from
                    # two different generations in the same pair.
                    candidate = read(path)
                    if path.stat().st_mtime_ns != version:
                        continue
                    if cfg and cfg.get("main") and candidate.get("main"):
                        edits = [k for k in ("main", "backup") if cfg[k] != candidate[k]]
                        changed = [k for k in ("main", "backup")
                                   if k in edits or mtu_for(cfg, k) != mtu_for(candidate, k)]
                        if preference(cfg) != preference(candidate):
                            policy = Failover()
                        elif changed:
                            policy.healthy_since = None
                            if any(policy.active == n and k in changed for k, n in zip(("main", "backup"), NAMES)):
                                policy = Failover()
                        ips = updated_ips(cfg, candidate, ips)
                    else:
                        ips = candidate.get("ips", [])
                    cfg, generation = candidate, version
                    if cfg.get("main"):
                        servers = settings(cfg)
                    dns, pending = start + 300, None
                    failed = {name: 0 for name in NAMES}
                    if last_active is None:
                        try:
                            pbr.reconcile(cfg, None)
                        except RuntimeError as exc:
                            print("PBR ещё не готов.", exc, flush=True)
                    # Refresh endpoint exclusions before starting/restarting Xray.
                    dns_manager.reconcile(cfg, last_active, ips)
                latency = dict.fromkeys(NAMES)
                test_token = None
                if cfg.get("main"):
                    if pending is not None and pending.done():
                        ips, pending = pending.result(), None
                        dns_manager.reconcile(cfg, last_active, ips)
                    if start >= dns and pending is None:
                        pending = pool.submit(refresh, servers, ips)
                        dns = start + 300
                    dns_manager.protect_endpoints(ips)
                    effective, test_token = transient_config(cfg, generation, last_active)
                    configs = render(effective, ips)
                    jobs = {n: pool.submit(tunnels[n].measure, configs[n]) for n in NAMES}
                    latency = {n: jobs[n].result() for n in NAMES}
                    for n in NAMES:
                        failed[n] = failed[n] + 1 if latency[n] is None else 0
                        if failed[n] >= 12:
                            tunnels[n].close()
                            failed[n] = 0
                            dns = 0
                if stop.is_set():
                    break
                active = policy.choose(latency[MAIN] is not None, latency[BACKUP] is not None,
                                       time.monotonic(), cfg["recover"],
                                       BACKUP if preference(cfg) == "backup" else MAIN)
                pbr_ok = True
                try:
                    pbr.reconcile(cfg, active)
                    last_error = None
                except RuntimeError as exc:
                    active = None
                    pbr_ok = False
                    if last_error != str(exc):
                        print("Ошибка PBR.", exc, flush=True)
                        last_error = str(exc)
                    try:
                        pbr.reconcile(cfg, None)
                    except RuntimeError:
                        pass
                route_manager.reconcile(cfg, active, ips, pbr_ok=pbr_ok)
                dns_manager.reconcile(cfg, active, ips)
                if active != last_active:
                    if last_active and shutil.which("conntrack"):
                        # Evict only NAT state belonging to the previous TUN.
                        try:
                            subprocess.run(["conntrack", "-D", "-q", TUN_IP[last_active]],
                                           capture_output=True, timeout=3)
                        except (OSError, subprocess.TimeoutExpired):
                            pass
                    print("Активный канал", active or "отсутствует", flush=True)
                    history.append({"time": int(time.time()), "from": last_active, "to": active,
                                    "preferred": preference(cfg)})
                    history = history[-50:]
                    last_active = active
                pids = {n: t.child.pid for n, t in tunnels.items() if t.child and t.child.poll() is None}
                save(RUN / "state.json", {"active": active, "latency": latency,
                                         "pids": pids, "history": history,
                                         "mtu_actual": {n: t.actual_mtu() for n, t in tunnels.items()},
                                         "telemetry": sampler.sample(pids), "mtu_test": test_token,
                                         "dns": dns_manager.status(), "routing": route_manager.status(),
                                         "stamp": time.monotonic(), "generation": generation})
                stop.wait(max(0.1, INTERVAL - (time.monotonic() - start)))
        finally:
            stop.set()
            dns_manager.close()
            # Existing routing guards stay in place; closing both TUNs and
            # the PBR blackhole prevents forced traffic using the WAN.
            if cfg:
                try:
                    pbr.reconcile(cfg, None)
                except RuntimeError as exc:
                    print("Не удалось проверить блокировку PBR.", exc, flush=True)
            for tunnel in tunnels.values():
                tunnel.close()
            (RUN / "state.json").unlink(missing_ok=True)
