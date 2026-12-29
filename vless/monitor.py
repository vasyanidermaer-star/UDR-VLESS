"""One supervisor per ordered chain. Availability always requires end-to-end HTTPS."""
import fcntl
import functools
import ipaddress
import os
import re
import signal
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from collections import Counter, deque
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor, wait
from pathlib import Path
from urllib.parse import urlsplit

from . import quality as health, guard_policy, nexus
from . import xray_worker, events, restart, roles, switch_trial, netfilter, pbr, wan, ipv6, chain, telemetry, priority, profiles
from .config import BASE, RUN, NAMES, TUN_IP, base_roles, read, save, resolve, mtu_for, preference, latency_limit, loss_limit, checks

MAIN, BACKUP = NAMES
INTERVAL = 5
FAILS = 3
RESTART_AFTER = 12
TUN_TIMEOUT = 4
INITIAL_TUN_TIMEOUT = 16
TARGETS = ("https://1.1.1.1/cdn-cgi/trace", "https://8.8.8.8/")


class ProbeWindow:
    """Bounded history of actual HTTPS checks for a single endpoint."""
    def __init__(self):
        self.samples = deque(maxlen=20)
        self.started = time.monotonic_ns()
        self.check_count = self.error_count = self.latency_sum = 0
        self.failed = 0
        self.retry_at = 0
        self.failed_since = self.last_check = None
        self.failures = []
        self.observed_ms = self.last_total_ms = self.received = None
        self.skipped = 0
        self.errors = deque(maxlen=20)

    def observe(self, now, ms, failures, elapsed=None, options=None):
        self.last_check = now
        self.last_total_ms = elapsed
        self.failures = failures
        self.samples.append((now, ms is None))
        self.check_count += 1
        self.error_count += int(ms is None)
        self.latency_sum += ms or 0
        self.observed_ms = ms
        self.errors.append((now, tuple(failures), ms is None))
        self.failed = self.failed + 1 if ms is None else 0
        # Only failed standbys back off. The optional RX shortcut is independent.
        delay = 60 if self.failed >= 24 else 30 if self.failed >= 18 else 15 if self.failed >= RESTART_AFTER else 0
        if self.failed <= 1:
            self.failed_since = now if self.failed else None
        if options and options["retry_after"]:
            age = now - self.failed_since if self.failed else 0
            delay = (options["retry_late_every"] if age >= options["retry_late_after"] else
                     options["retry_every"] if age >= options["retry_after"] else 0)
        self.retry_at = now + delay

    def counters(self):
        # Cumulative completed HTTPS checks. Never sum overlapping 20-probe windows.
        return [self.started, self.check_count, self.error_count, self.latency_sum, self.skipped]

    def _recent_failures(self, now, count, stages):
        last = list(self.errors)[-count:]
        return (len(last) == count and all(failed and errors and set(errors) <= stages
                and 0 <= now - when <= 45 for when, errors, failed in last))

    def stale_connections(self, now):
        """Two consecutive transport failures. No authority to change routes."""
        return (self.failed == FAILS - 1 and self._recent_failures(
            now, FAILS - 1, {"tcp_connect", "tls_handshake", "http_exchange"}))

    def offline(self, now):
        """Only recent end-to-end failures can authorize a borrowing profile."""
        return self._recent_failures(now, FAILS, {"tcp_connect", "tls_handshake", "http_exchange", "http_status"})

    def stats(self, now):
        while self.samples and now - self.samples[0][0] > 120:
            self.samples.popleft()
        count = len(self.samples)
        errors = sum(failed for _, failed in self.samples)
        return {"samples": count, "failed": errors,
                "loss_pct": round(errors * 100 / count, 1) if count else None,
                "retry_in": max(0, round(self.retry_at - now))}

    def source(self, checked, ms, *, opening, queued):
        if checked:
            return "https"
        if ms is not None:
            return "rx"
        if opening:
            return "starting"
        if self.failed:
            return "backoff"
        return "queued" if queued else "idle"

    def details(self, now, source):
        data = self.stats(now)
        data["source"] = source
        data["age_seconds"] = max(0, round(now - self.last_check)) if self.last_check is not None else None
        data["skipped"] = self.skipped
        # A failed first target followed by a successful second target is not a lost probe.
        data["stages"] = dict(Counter(stage for t, stages, failed in self.errors
                                     if failed and now - t <= 120 for stage in stages))
        data["fallbacks"] = sum(bool(stages) and not failed for t, stages, failed in self.errors if now - t <= 120)
        data["fallback_stages"] = dict(Counter(stage for t, stages, failed in self.errors
                                                if not failed and now - t <= 120 for stage in stages))
        # A previous loss or an unsuccessful first target followed by a
        # successful retry must not be blamed for a later hard failover.
        if self.failed >= FAILS and source == "https":
            last = list(self.errors)[-FAILS:]
            if len(last) == FAILS and 0 <= now - last[0][0] <= 120:
                reasons = Counter(stage for _, stages, _ in last for stage in stages if stage in events.STAGES)
                data["outage"] = dict(checks=FAILS, span_ms=round((now - last[0][0]) * 1000), stages=dict(reasons))
        data["last_total_ms"] = self.last_total_ms if self.samples else None
        data["last_fallback"] = bool(self.samples and self.failures and self.observed_ms is not None)
        return data

    def can_defer(self, now, current, minimum, age):
        if (not minimum or not current or not self.received or self.failed or self.observed_ms is None
                or self.last_check is None or not 0 <= now - self.last_check <= age - INTERVAL):
            return False
        stamp, previous = self.received
        if not 0 < now - stamp <= 2 * INTERVAL or current[:2] != previous[:2]:
            return False
        delta, packets = current[2] - previous[2], current[3] - previous[3]
        # An inbound TCP ACK from the local user-space stack is not evidence
        # that traffic is arriving from the remote server.
        return packets > 0 and delta >= minimum and delta >= packets * 512


class ColdStart:
    """Track original channels until each has successfully configured its TUN."""
    def __init__(self, configs):
        # A first attempt can time out before a faster sibling starts.
        # Its retry still belongs to the initial launch, even for a pair.
        self.pending = dict(configs)

    @contextmanager
    def turn(self, directory, active, tunnels, configs, windows):
        """Limit simultaneous empty secondary profiles, never an existing path."""
        if active or any(t.child is not None or t.opening for t in tunnels.values()):
            yield True
            return
        # A forced restart after repeated failures can leave a whole
        # profile without TUNs. Reuse the bounded initial launch policy
        # only in that case, never when restarting an ordinary standby.
        if (all(windows[n].failed >= FAILS for n in configs)
                and any(windows[n].failed >= RESTART_AFTER for n in configs)):
            self.pending = dict(configs)
        if directory is None:
            # The primary also runs the router DNS proxy.
            yield True
            return
        # Workers have already reconciled their blocking PBR routes.
        # Let two secondary profiles start their first batch together.
        # A waiting worker keeps publishing state and servicing controls.
        for index in range(profiles.COLD_START_SLOTS):
            path = directory / (".xray-launch-%d.lock" % index)
            fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
            try:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    continue
                yield True
                return
            finally:
                os.close(fd)
        yield False

    def submit(self, pool, tunnels, configs, windows, due, extra, preferred):
        # A changed configuration is a normal replacement. Never carry the
        # first-launch allowance across it, a removal or an earlier success.
        for name in tuple(self.pending):
            if (name not in tunnels or configs[name] != self.pending[name]
                    or tunnels[name].config is not None):
                del self.pending[name]
        # Check running links immediately, even while the next pair starts.
        jobs = {n: pool.submit(t.measure, configs[n], *extra) for n, t in tunnels.items()
                if n in due and n not in self.pending}
        # Finish outstanding launches first. Give untried links a turn
        # before retrying the same stalled pair, respecting channel order.
        queue = [n for n in configs if n in self.pending and n in due]
        queue.sort(key=lambda n: (not tunnels[n].opening, windows[n].check_count, n != preferred))
        width = 3 if len(configs) <= 3 else 2
        # After every remaining TUN failed to start, let one retry get
        # CPU time first. Never delay a running link or an unfinished PID.
        if len(queue) > 1 and all(not tunnels[n].opening and windows[n].failures == ["tunnel_setup"]
                                  for n in queue):
            width = 1
        deadline = time.monotonic() + 1
        while queue:
            group, queue = queue[:width], queue[width:]
            batch = {n: pool.submit(tunnels[n].measure, configs[n], *extra, initial=True) for n in group}
            jobs.update(batch)
            if queue:
                # Fast groups can complete in one pass. Under load leave the
                # rest for later, without adding serial waits for probes.
                remaining = deadline - time.monotonic()
                if remaining <= 0 or wait(batch.values(), timeout=remaining).not_done:
                    break
                if any(job.result() is None for job in batch.values()):
                    break
        return jobs


def measure_pair(pool, tunnels, configs, windows, active, now, force=False, *, rx_min=0, max_age=60,
                 options=None, shared_groups=(), startup=None, preferred=None):
    latency = dict.fromkeys(tunnels)
    elapsed = {}
    failures = {name: window.failures for name, window in windows.items()}
    deferred = None
    if rx_min and active and not force:
        current = tunnels[active].received(configs[active])
        if windows[active].can_defer(now, current, rx_min, max_age):
            deferred = active
            windows[active].skipped += 1
            latency[active] = windows[active].observed_ms
    extra = (options["check_target"],) if options and options["check_target"] else ()
    measured = set()

    def collect(jobs):
        for name, job in jobs.items():
            sample = job.result()
            if sample is not None:
                latency[name], failures[name], elapsed[name] = sample
                measured.add(name)
                if startup is not None and name in startup.pending and tunnels[name].config is not None:
                    # An HTTPS failure can follow a successful TUN setup.
                    # Later manual restarts use the ordinary standby limit.
                    startup.pending.pop(name)

    due = {name for name in tunnels
           if name != deferred and (force or not active or name == active or windows[name].retry_at <= now)}
    if startup is not None and startup.pending:
        jobs = startup.submit(pool, tunnels, configs, windows, due, extra, preferred)
    else:
        jobs = {n: pool.submit(t.measure, configs[n], *extra) for n, t in tunnels.items() if n in due}
    collect(jobs)
    # Do not let a backoff postpone a hard failover, even for one cycle.
    needed = set(tunnels) if active and latency[active] is None else set()
    for group in shared_groups:
        if all(latency.get(name) is None for name in group):
            needed.update(tunnels.keys() & set(group))
    if needed:
        collect({name: pool.submit(tunnels[name].measure, configs[name], *extra)
                 for name in needed - due})
    for name in measured:
        windows[name].observe(now, latency[name], failures[name], elapsed[name], options)
    if rx_min and active:
        # Sample after the request so its bytes do not count as real traffic.
        value = tunnels[active].received(configs[active])
        windows[active].received = (now, value) if value else None
    return latency, failures, measured


class Failover:
    def __init__(self, names=NAMES):
        self.names = names
        self.active = None
        self.chosen_at = None
        self.failed = 0
        self.degraded = 0
        self.healthy_since = {}
        self.reason = None
        self.series_count, self.series_id = 0, None

    def reordered(self, names):
        """Apply an operator permutation without failing back on a spare-only edit."""
        updated = Failover(names)
        if names[0] == self.names[0] and self.active in names:
            updated.active = self.active
            updated.chosen_at = self.chosen_at
            updated.failed = self.failed
        return updated

    def reset_quality(self):
        self.degraded = 0
        self.series_count, self.series_id = 0, None
        self.healthy_since = {}

    def choose(self, latency, now, recover, preferred=MAIN, *, limit=0, loss=0, quality=None, trial=False,
               min_dwell=0, network=None):
        first = preferred if preferred in self.names else self.names[0]
        order = (first, *(name for name in self.names if name != first))
        up = [name for name in order if latency.get(name) is not None]
        # A separate recovery threshold keeps a borderline channel from flapping.
        recovery_limit = limit * 4 // 5
        def loss_state(name):
            if not loss:
                return False, True
            stats = (quality or {}).get(name, {})
            n = stats.get("samples", 0)
            if n < 6:
                return False, False
            errors = stats["failed"] * 100
            return errors >= loss * n, errors <= loss * n * 4 // 5

        estimates = {name: health.verdict((quality or {}).get(name, {}), network, now) for name in order}
        good = [name for name in up if not trial and (not limit or latency[name] <= recovery_limit)
                and loss_state(name)[1] and estimates[name][1]]
        self.healthy_since = {name: self.healthy_since.get(name, now) for name in good}
        self.reason = None
        if self.active not in order:
            self.active = up[0] if up else None
            self.chosen_at = now if self.active else None
            self.reason = "available"
            self.failed = self.degraded = self.series_count = 0
            self.series_id = None
            return self.active

        if self.chosen_at is None:
            self.chosen_at = now
        settled = now >= self.chosen_at + min_dwell
        current_ms = latency[self.active]
        self.failed = self.failed + 1 if current_ms is None else 0
        losing = loss_state(self.active)[0]
        slow = limit and (current_ms is None or current_ms > limit)
        other = next((name for name in good if name != self.active), None)
        quality_bad = other is not None and (slow or losing)
        self.degraded = self.degraded + 1 if quality_bad else 0
        bad, _, stamp = estimates[self.active]
        if not bad or trial or current_ms is None:
            self.series_count = 0
        elif self.series_id != stamp:
            self.series_count += 1
        self.series_id = stamp
        network_bad = bool(network and other and self.series_count >= network["network_bad"])
        recovered = next((name for name in order[:order.index(self.active)]
                          if name in good and now >= self.healthy_since[name] + recover), None)
        if self.failed >= FAILS:
            self.active = next((name for name in up if name != self.active), None)
            self.reason = "unavailable"
        elif settled and network_bad:
            self.active = other
            self.reason = "network"
        elif settled and self.degraded >= FAILS:
            self.active = other
            self.reason = "loss" if losing else "quality"
        elif (settled or network and network["network_interval"]) and recovered:
            self.active = recovered
            self.reason = "preferred"
        if self.reason:
            self.chosen_at = now if self.active else None
            self.failed = self.degraded = 0
            self.series_id, self.series_count = None, 0
        return self.active


def repair_token(runtime):
    try:
        job = read(runtime / "repair.json", {})
        token = job.get("token")
        if isinstance(token, str) and re.fullmatch(r"[a-f0-9]{32}", token):
            return token
    except (OSError, ValueError, RecursionError, AttributeError):
        pass
    return None


def route_candidates(policy, latency, reserved):
    """Keep the live health snapshot intact for borrowers and diagnostics."""
    if reserved and chain.role_for(policy.names, policy.active) in reserved:
        # A newly reserved channel must not survive the normal failure delay.
        policy.active = None
        policy.reset_quality()
    return profiles.eligible(latency, reserved, policy.names)


def has_pins(cfg, profile=None, base=None):
    """Pinned connections use the same source IP but a different routing mark."""
    try:
        owner = read((base or BASE) / "config.json", {}) if profile else cfg
        prefix = (profile or "primary") + ":" + cfg["rail"] + ":"
        return any(row["target"].startswith(("role:" + prefix, "vless:" + prefix))
                   for row in owner.get("routing", {}).get("assignments", ()))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return True  # Never clear other sessions when ownership is uncertain.


def forget_ipv4(address, cfg, *, shared):
    if not shutil.which("conntrack"):
        return
    # A shared TUN has a single IPv4 MASQUERADE address. Without a matching
    # connection mark ownership is ambiguous, so leave that flow untouched.
    selector = ["--mark", cfg["mark"]] if shared else []
    try:
        subprocess.run(["conntrack", "-D", "-q", address, *selector], capture_output=True, timeout=3)
    except (OSError, subprocess.TimeoutExpired):
        pass


def apply_route(cfg, policy, latency, *, active6=None):
    """Confirm the real FIB before publishing a switch. Never try an untested alternative."""
    wanted = policy.active
    candidates = [wanted]
    if wanted:
        candidates.extend(n for n in policy.names if n != wanted and latency[n] is not None)
    problem = None
    for name in candidates:
        try:
            if active6 and active6 == name:
                pbr.reconcile(cfg, name, policy.names, active6=active6)
            else:
                pbr.reconcile(cfg, name, policy.names)
            if name and not pbr.effective_route(cfg, name):
                raise RuntimeError("Ядро не подтвердило маршрут через " + name)
        except RuntimeError as exc:
            problem = str(exc)
            continue
        if name != wanted:
            policy.active = name
            policy.reason = "routing"
            policy.failed = 0
            policy.reset_quality()
        return name, True, problem
    policy.active = None
    policy.failed = 0
    policy.reset_quality()
    if wanted:
        try:
            pbr.reconcile(cfg, None, policy.names)
        except RuntimeError:
            pass
    return None, False, problem


@functools.lru_cache(maxsize=1)
def _tls():
    # Share the CA store between probes, but always check a new TCP/TLS session.
    return ssl.create_default_context()


class _ProbeError(OSError):
    def __init__(self, stage):
        super().__init__(stage)
        self.stage = stage


def _quad9_status(ip, label, sock, deadline, ready):
    # A bodyless GET normally receives 400. Quad9 now rejects HTTP/1.1
    # altogether (505). Negotiate HTTP/2 without accepting a 5xx as healthy.
    try:
        from . import dohcurl
    except ImportError:
        return None
    try:
        client = dohcurl.Connection()
    except dohcurl.Unavailable:
        return None
    try:
        return 200 <= client.probe(ip, label, sock, deadline, ready) < 500
    finally:
        client.close()


def https_status(name, url, timeout=2, *, source6=None, mark6=None, server6=None, tls_only=False):
    """Check a literal destination on this TUN only. No proxy, DNS or redirects."""
    target = urlsplit(url)
    if source6:
        ip = str(ipaddress.IPv6Address(target.hostname))
        if (ipaddress.IPv6Address(source6) not in ipv6.SOURCES or
                (ip, server6) not in ((ipv6.TARGET, "one.one.one.one"), ("2001:4860:4860::8888", "dns.google"))):
            raise ValueError("Недопустимый адрес проверки IPv6.")
        label = server6
    else:
        ip = str(ipaddress.IPv4Address(target.hostname))
        # Quad9 uses a DNS name in its certificate. The connection itself
        # stays pinned to 9.9.9.9 on the selected TUN, without a DNS lookup.
        label = "dns.quad9.net" if url == health.QUAD9 else ip
    if (not chain.allowed(name)
            or target.scheme != "https" or target.port is not None):
        raise ValueError("Проверьте интерфейс и адрес проверки.")
    deadline = time.monotonic() + timeout

    def remaining():
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("HTTPS timeout")
        return left

    request = ("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (target.path or "/", label)).encode("ascii")
    stage = "tun_socket"
    try:
        with socket.socket(socket.AF_INET6 if source6 else socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, name.encode("ascii") + b"\0")
            if source6:
                number = int(pbr._mark(mark6).split("/")[0], 16)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, number.to_bytes(4, sys.byteorder))
                sock.bind((source6, 0))
            stage = "tcp_connect"
            sock.settimeout(remaining())
            sock.connect((ip, 443))
            stage = "tls_handshake"
            if url == health.QUAD9 and not tls_only:
                def ready():
                    nonlocal stage
                    stage = "http_exchange"
                    remaining()
                result = _quad9_status(ip, label, sock, deadline, ready)
                if result is not None:
                    return result
                # A system without the optional library keeps the native
                # check on this same, still unused socket.
            sock.settimeout(remaining())
            with _tls().wrap_socket(sock, server_hostname=label) as conn:
                if tls_only:
                    return True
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


def probe_result(name, target=0):
    failures = []
    for url in health.targets(target):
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


def timed_probe(name, target=0):
    """Time all attempts together, leaving the failover latency signal unchanged."""
    start = time.monotonic_ns()
    ms, stages = probe_result(name, target) if target else probe_result(name)
    elapsed = round((time.monotonic_ns() - start) / 1_000_000)
    return ms, stages, max(1, ms or 0, elapsed)


def probe(name):
    return probe_result(name)[0]


class Tunnel:
    def __init__(self, name, runtime=RUN, address=None, *, startup_done=None):
        self.name = name
        self.runtime = runtime
        self.address = address or TUN_IP[name]
        self.child = self.config = None
        self._transport = None
        self.dev = Path("/sys/class/net") / name
        self.startup_done = startup_done
        # An unfinished cold launch belongs to this tunnel, but its process
        # must not appear in reports, telemetry or shared routes yet.
        self._opening = None

    @property
    def opening(self):
        return self._opening is not None

    def close(self):
        child = self._opening[0] if self._opening is not None else self.child
        if child and child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        if child:
            (self.runtime / (self.name + ".json")).unlink(missing_ok=True)
        if getattr(self, "_transport", None) is not None:
            self._transport.close()
            self._transport = None
        self.child = self.config = self._opening = None

    def _wait_for_tun(self, begin, defer):
        while True:
            if self.child.poll() is not None:
                if self.child.returncode in nexus.PROBE_ERRORS and getattr(self, "_h3", False):
                    raise RuntimeError(nexus.PROBE_ERRORS[self.child.returncode])
                raise RuntimeError(self.name + " не запустился. Проверьте Xray и /dev/net/tun.")
            if self.dev.exists():
                return True
            elapsed = time.monotonic() - begin
            if elapsed >= INITIAL_TUN_TIMEOUT:
                raise RuntimeError("Нет интерфейса " + self.name)
            if elapsed >= TUN_TIMEOUT and (self.startup_done is None or self.startup_done.is_set()):
                if defer:
                    return False
                raise RuntimeError("Нет интерфейса " + self.name)
            time.sleep(.1)

    def ensure(self, config, *, defer=False):
        if getattr(self, "_transport", None) is not None and not self._transport.alive:
            self.close()
        if (self.child and self.child.poll() is None and config == self.config
                and self.dev.exists() and (self.dev / "flags").exists()
                and int((self.dev / "flags").read_text().strip(), 16) & 1):
            return True
        if self._opening is not None and config == self._opening[1]:
            self.child, _, begin = self._opening
            self._opening = None
        else:
            self.close()
            if self.dev.exists():
                raise RuntimeError(self.name + " уже занят. Чужой интерфейс не изменён.")
            path = self.runtime / (self.name + ".json")
            self._h3 = "nexus" in config
            binary = nexus.checked(BASE) if self._h3 else BASE / "xray"
            try:
                rendered = nexus.runtime(config, self.name, self.address) if self._h3 else config
                if "transport" in config:
                    from . import tunnel_link
                    rendered, self._transport = tunnel_link.launch(BASE, self.runtime, config)
                save(path, rendered)
                self.child = subprocess.Popen(xray_worker.command(binary, path),
                                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                              stdin=subprocess.DEVNULL)
            except Exception:
                self.close()
                path.unlink(missing_ok=True)
                raise
            begin = time.monotonic()
        try:
            if not self._wait_for_tun(begin, defer):
                self._opening = (self.child, config, begin)
                self.child = None
                return False
            mtu = config["inbounds"][0]["settings"]["mtu"]
            for args in (["ip", "-4", "addr", "replace", self.address + "/32", "dev", self.name],
                         ["ip", "link", "set", "dev", self.name, "mtu", str(mtu), "up"],
                         ["sysctl", "-qw", "net.ipv4.conf.%s.rp_filter=0" % self.name]):
                subprocess.run(args, check=True, timeout=4)
            self.config = config
            if self.startup_done is not None:
                self.startup_done.set()
            return True
        except Exception:
            self.close()
            raise

    def received(self, config):
        if getattr(self, "_transport", None) is not None and not self._transport.alive:
            return None
        if not self.child or self.child.poll() is not None or self.config != config:
            return None
        try:
            if not int((self.dev / "flags").read_text().strip(), 16) & 1:
                return None
            stats = self.dev / "statistics"
            return (self.child.pid, int((self.dev / "ifindex").read_text()),
                    int((stats / "rx_bytes").read_text()), int((stats / "rx_packets").read_text()))
        except (OSError, ValueError):
            return None

    def actual_mtu(self):
        if not self.child or self.child.poll() is not None:
            return None
        try:
            return int((self.dev / "mtu").read_text().strip())
        except (OSError, ValueError):
            return None

    def measure(self, config, target=0, *, initial=False):
        # A cold launch can yield to a faster peer. A later replacement
        # keeps the ordinary synchronous timeout, even on a long chain.
        cold = initial or (self.startup_done is not None and not self.startup_done.is_set())
        resume = self._opening is not None and self._opening[1] == config
        try:
            if not self.ensure(config, defer=cold or resume or "nexus" in config):
                return None  # In progress. No HTTPS sample or failure yet.
        except (ValueError, KeyError, TypeError):
            print(self.name, "Настройки или модуль туннеля недоступны.", flush=True)
            return None, ["tunnel_setup"], None
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            print(self.name, "не удалось поднять TUN.", exc, flush=True)
            return None, ["tunnel_setup"], None
        return timed_probe(self.name, target) if target else timed_probe(self.name)


def refresh(servers, ips, followed=False, same_ip=False, targets=()):
    # A DNS outage shouldn't take down either already configured tunnel.
    result = list(ips)
    for i, srv in enumerate(servers):
        try:
            candidate = resolve(srv["host"])
            if candidate in targets:
                print("DNS вернул адрес цели проверки HTTPS. Сохраняю прежний адрес канала.", flush=True)
                continue
            if not followed or (ipaddress.IPv4Address(candidate).is_global
                                and not ipaddress.IPv4Address(candidate).is_multicast):
                result[i] = candidate
        except ValueError:
            continue
    if not chain.safe(result, same_ip=same_ip):
        print("DNS вернул недопустимое сочетание адресов. Сохраняю прежние IPv4.", flush=True)
        return ips
    return result


def updated_ips(cfg, candidate, ips):
    """Adopt changed URLs and preflight IPs, keeping other live DNS results."""
    if bool(cfg.get("single")) != bool(candidate.get("single")):
        return chain.addresses(candidate)
    kept = [candidate["ips"][i] if cfg[role] != candidate[role] or
            cfg["ips"][i] != candidate["ips"][i] else ips[i]
            for i, role in enumerate(base_roles(candidate))]
    prior = {row["link"]: (row["ip"], live) for row, live in zip(chain.items(cfg), ips[2:])}
    for row in chain.items(candidate):
        cached, live = prior.get(row["link"], (None, None))
        kept.append(live if cached == row["ip"] else row["ip"])
    if cfg.get("tun_order") != candidate.get("tun_order"):
        # A DNS refresh may already have superseded a stored endpoint IP.
        live = {(chain.link_at(cfg, key), ip): addr
                for key, ip, addr in zip(chain.ROLES, chain.addresses(cfg), ips)}
        kept = [live.get((chain.link_at(candidate, key), ip), ip)
                for key, ip in zip(chain.ROLES, chain.addresses(candidate))]
    if candidate.get("check_target") == 4 and candidate.get("compat_targets"):
        # A previous DNS refresh may have learned one of the newly selected targets.
        original = chain.addresses(candidate)
        kept = [original[i] if ip in candidate["compat_targets"] else ip for i, ip in enumerate(kept)]
    return kept if chain.safe(kept, same_ip=candidate.get("same_ip")) else chain.addresses(candidate)


def boot_id():
    """A monotonic deadline from a previous boot must never become valid again."""
    value = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value):
        raise ValueError("Не удалось определить текущую загрузку UDR.")
    return value


def mtu_request(base, slot):
    if slot not in chain.SLOTS:
        raise ValueError("Неизвестный профиль для подбора MTU.")
    return base / ("mtu-test.json" if slot == "primary" else "mtu-test-" + slot + ".json")


def transient_config(cfg, generation, active, slot="primary"):
    """Only the inactive TUN can receive a temporary, expiring MTU override."""
    try:
        job = read(mtu_request(BASE, slot), {})
        role = job.get("role")
        if (role not in chain.ROLES or job.get("generation") != generation
                or type(job.get("deadline")) not in (int, float)
                or not 0 < job["deadline"] - time.monotonic() <= 240
                or not isinstance(job.get("token"), str)
                or not re.fullmatch(r"[0-9a-f]{32}", job["token"])
                or job.get("boot_id") != boot_id()):
            return cfg, None
        name = chain.device(slot, role, cfg)
        devices = chain.names(slot, cfg)
        if (job.get("profile", "primary") != slot or name not in devices or active == name
                or not restart.independent(slot, role, BASE)
                or active not in devices or job.get("active", active) != active):
            return cfg, None
        chain.require_variable_mtu(cfg, role)
        candidate = chain.with_mtu(cfg, role, job.get("mtu"))
        return dict(candidate, _mtu_probe_device=name), job["token"]
    except (OSError, ValueError, TypeError, AttributeError, RecursionError, OverflowError):
        return cfg, None


def _background(target, *args):
    # Linux applies PRIO_PROCESS to the calling thread. Never raise an
    # already lower scheduling priority or change the failover thread.
    def invoke():
        try:
            if os.getpriority(os.PRIO_PROCESS, 0) < 5:
                os.setpriority(os.PRIO_PROCESS, 0, 5)
        except (OSError, AttributeError):
            pass
        target(*args)

    worker = threading.Thread(target=invoke, daemon=True, name=target.__module__.split(".")[-1])
    worker.start()
    return worker


def run(profile=None):
    os.umask(0o077)
    stop = threading.Event()
    shutdown = threading.Event()
    startup_done = threading.Event()

    def terminate(*_):
        startup_done.set()
        shutdown.set()
        stop.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, terminate)
    primary = profile is None
    if not primary and "shared" in profiles.read_registry(BASE).get(profile, {}):
        from . import shared
        return shared.run(profile, stop, BASE, RUN)
    names, addresses = (NAMES, TUN_IP) if primary else profiles.layout(profile)
    runtime = RUN if primary else RUN / ("profile-" + profile)
    runtime.mkdir(mode=0o700, parents=True, exist_ok=True)
    six = ipv6.Manager(profile or "primary", runtime, base=BASE)
    workers = profiles.Workers() if primary else None
    counter = mqtt_worker = report_worker = export_worker = connection_worker = None
    if primary:
        from . import direct_rules, firmware, traffic_mode, wan_guard
        from . import dns as dns_control, routing, routecheck, profile_control, subscriptions
        from . import accounting, backup_remote, backup_schedule, backup_telegram, mqtt, reports, notify, bot, maintenance, tool_control

        # A previous process may have died without revoking its kernel lease.
        # Never resume a direct session from disk or start a TUN under it.
        direct_rules.recover()
        switch = traffic_mode.Switch(BASE, RUN, stop, shutdown)
        restoring = traffic_mode.status(RUN)

        from . import exporter, modules
        def optional(module):
            name = module.__name__.split(".")[-1]
            return _background(modules.supervise, stop, name, module.run, BASE, RUN)

        report_worker = optional(reports)
        export_worker = optional(exporter)
        optional(notify)
        optional(bot)
        mqtt_worker = optional(mqtt)
        counter = optional(accounting)

        inspector = threading.Thread(target=routecheck.serve_requests, args=(stop,), daemon=True)
        inspector.start()
        controller = threading.Thread(target=profile_control.serve, args=(shutdown, RUN, switch), daemon=True)
        controller.start()
        _background(tool_control.serve, stop, RUN)
        from . import connection_agent
        connection_worker = _background(connection_agent.run, stop, BASE, RUN)
        _background(wan_guard.run, shutdown, BASE, RUN)
        _background(firmware.run, stop, BASE, RUN)
        _background(subscriptions.run_refreshes, stop, BASE, RUN)
        _background(backup_schedule.run_scheduled, stop, BASE, RUN)
        _background(backup_remote.run_scheduled, stop, BASE, RUN)
        _background(backup_telegram.run_scheduled, stop, BASE, RUN)
        threading.Thread(target=maintenance.watch, args=(stop, BASE), daemon=True).start()
    path = BASE / ("config.json" if primary else profiles.REGISTRY)
    tunnels = {name: Tunnel(name, runtime, addresses[name], startup_done=startup_done) for name in names}
    generation = cfg = last_active = last_error = None
    startup = None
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
    windows = {name: ProbeWindow() for name in names}
    last_trial = last_identity = last_repair = None
    drill = switch_trial.Trial()
    last_restart = time.monotonic()
    worker_error = None
    published_ips = None
    was_wan = False
    native = guard_policy.Session(BASE, profile or "primary")
    cleanup_wan = (BASE / wan.FILE).exists()
    installing = netfilter.installing(BASE)
    observer = health.Background()
    shared_groups = ()
    attached = None
    with ThreadPoolExecutor(max_workers=chain.LIMIT + 4) as pool, ThreadPoolExecutor(max_workers=3) as background:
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
                proposal = roles.pending(runtime, version, start)
                # A trial has a distinct generation. Readers must not attribute a
                # provisional TUN, health sample or role to the persistent order.
                next_generation = proposal["ticket"] if proposal else version
                if next_generation != generation:
                    # A replacement is a complete snapshot. Never load URLs from
                    # two different generations in the same pair.
                    candidate = read(path) if primary else profiles.read_registry(BASE).get(profile)
                    if candidate is None:
                        break
                    if path.stat().st_mtime_ns != version:
                        continue
                    if proposal:
                        trial_config = roles.proposed_if_current(candidate, proposal, base=BASE)
                        if "replace" in proposal and policy.active != proposal["keep"]:
                            trial_config = None
                        if trial_config is not None:
                            candidate = trial_config
                        else:
                            proposal, next_generation = None, version
                    next_names, next_addresses = chain.layout(profile or "primary", candidate)
                    permutation = names != next_names and set(next_names) == set(names)
                    if permutation:
                        names = six.names = next_names
                        policy = policy.reordered(names)
                    elif next_names != names or chain.items(cfg or {}) != chain.items(candidate):
                        # Withdraw the IPv6 route before retiring its device. Do
                        # not restart unchanged Xray processes or the first pair.
                        if was_wan:
                            wan.revoke(cfg)
                        if cfg and six.managed and names != next_names:
                            six.close(cfg)
                        for stale in set(names) - set(next_names):
                            tunnels[stale].close()
                        tunnels = {n: tunnels.get(n) or Tunnel(n, runtime, next_addresses[n], startup_done=startup_done)
                                   for n in next_names}
                        current = policy.active
                        # Editing a different standby must not withdraw a healthy extra TUN.
                        keep_extra = (current in names[2:] and current in next_names[2:]
                                      and chain.items(cfg)[names.index(current) - 2] ==
                                      chain.items(candidate)[next_names.index(current) - 2])
                        names = six.names = next_names
                        addresses = {**addresses, **next_addresses}
                        sampler = telemetry.Sampler(names)
                        policy = Failover(names)
                        if current in names[:2] or keep_extra:
                            policy.active = current
                        elif current:
                            try:
                                pbr.reconcile(candidate, None, names)
                            except RuntimeError as exc:
                                print("PBR ещё не готов.", exc, flush=True)
                    if cfg and cfg.get("main") and candidate.get("main"):
                        edits = [k for k in ("main", "backup") if cfg.get(k) != candidate.get(k)]
                        changed = [k for k in ("main", "backup")
                                   if k in edits or mtu_for(cfg, k) != mtu_for(candidate, k)]
                        if preference(cfg) != preference(candidate):
                            policy = Failover(names)
                        elif (changed or latency_limit(cfg) != latency_limit(candidate)
                              or loss_limit(cfg) != loss_limit(candidate) or checks(cfg) != checks(candidate)
                              or cfg.get("compat_targets") != candidate.get("compat_targets")):
                            policy.reset_quality()
                            if not permutation and any(policy.active == n and k in changed for k, n in zip(("main", "backup"), names)):
                                policy = Failover(names)
                        ips = updated_ips(cfg, candidate, ips)
                    else:
                        ips = chain.addresses(candidate)
                    cfg, generation = candidate, next_generation
                    if not proposal:
                        priority.reconcile(runtime, cfg)
                    if not primary and not cfg.get("enabled"):
                        policy = Failover(names)
                        for tunnel in tunnels.values():
                            tunnel.close()
                    if cfg.get("main"):
                        servers = chain.servers(cfg)
                    dns, pending = start + 300, None
                    windows = {name: ProbeWindow() for name in names}
                    # Use the same short-lived table snapshots as the regular
                    # monitor pass. Each commit invalidates its own family.
                    with netfilter.snapshots():
                        if last_active is None:
                            try:
                                pbr.reconcile(cfg, None, names)
                            except RuntimeError as exc:
                                print("PBR ещё не готов.", exc, flush=True)
                        # Refresh endpoint exclusions before starting/restarting Xray.
                        if dns_manager:
                            dns_manager.reconcile(cfg, last_active, ips,
                                                  preparing=bool(cfg.get("main") and not last_active))
                latency = dict.fromkeys(names)
                probe_failures = {}
                admitted = True
                test_token = None
                measured = set()
                requested = None if proposal else priority.current(runtime, generation, start, cfg)
                repair = repair_token(runtime)
                trial_job = switch_trial.pending(runtime, generation, start)
                order, last_restart = restart.take(runtime, generation, last_restart, start, detailed=True)
                restart_role = (order or {}).get("role")
                limits = checks(cfg)
                limits["check_target"] = health.selection(cfg, limits["check_target"])
                if cfg.get("main") and (primary or cfg.get("enabled")):
                    if pending is not None and pending.done():
                        fresh_ips, pending = pending.result(), None
                        if fresh_ips != ips:
                            windows = {name: ProbeWindow() for name in names}
                            policy.reset_quality()
                        ips = fresh_ips
                        if dns_manager:
                            dns_manager.reconcile(cfg, last_active, ips)
                    if start >= dns and pending is None:
                        targets = limits["check_target"]
                        pending = pool.submit(refresh, servers, ips, bool(cfg.get("follow")), cfg.get("same_ip", False),
                                              targets if isinstance(targets, tuple) else ())
                        dns = start + 300
                    if not primary and ips != published_ips:
                        save(runtime / "endpoints.json", list(ips))
                        published_ips = list(ips)
                    if dns_manager:
                        dns_manager.protect_endpoints(ips)
                    effective, test_token = transient_config(cfg, generation, last_active, profile or "primary")
                    configs = chain.render(effective, ips, names)
                    selected_group = None
                    if (BASE / "connections.json").exists():
                        from . import connections
                        selected_group = connections.override(BASE, profile or "primary", configs, effective)
                    if selected_group != attached:
                        attached = selected_group
                        windows = {name: ProbeWindow() for name in names}
                        policy = Failover(names)
                        startup = None
                    if test_token != last_trial:
                        windows = {name: ProbeWindow() for name in names}
                        policy.reset_quality()
                        last_trial = test_token
                    if startup is None:
                        startup = ColdStart(configs)
                    first = requested["role"] if requested else preference(cfg)
                    first_name = names[chain.ROLES.index(first)] if first in chain.roles(names) else names[0]
                    with startup.turn(None if primary else RUN, last_active, tunnels, configs, windows) as admitted:
                        if admitted:
                            latency, probe_failures, measured = measure_pair(
                                pool, tunnels, configs, windows, last_active if last_active in names else None, start,
                                force=bool(test_token or trial_job or proposal or requested != previous_priority or restart_role
                                           or repair != last_repair or last_error),
                                rx_min=0 if latency_limit(cfg) or loss_limit(cfg) else limits["check_rx_min"],
                                max_age=limits["check_max_age"], options=limits, shared_groups=shared_groups,
                                startup=startup, preferred=first_name)
                    for n in measured:
                        if windows[n].failed and windows[n].failed % RESTART_AFTER == 0:
                            tunnels[n].close()
                            dns = 0
                if stop.is_set():
                    break
                now = time.monotonic()
                if proposal and (path.stat().st_mtime_ns != version or
                                 roles.pending(runtime, version, now) != proposal):
                    # An interrupted or expired trial cannot publish a late probe.
                    continue
                quality = {}
                for name, window in windows.items():
                    source = window.source(name in measured, latency[name], opening=tunnels[name].opening,
                                           queued=startup and name in startup.pending and cfg.get("enabled", True))
                    quality[name] = window.details(now, source if admitted else "queued")
                live = {n: (windows[n].started, t.child.pid) for n, t in tunnels.items()
                        if latency[n] is not None and t.child and t.child.poll() is None
                        and not (test_token or trial_job or proposal)}
                observer.sample(background, now, limits, live, last_active, quality,
                                dns=cfg.get("dns") if primary else None)
                reserved, shared_roles = set(), set()
                registry_ok = True
                if primary:
                    try:
                        registry = profiles.read_registry(BASE)
                        reserved = profiles.route_only(registry)
                        shared_roles = {role for row in registry.values() for role in row.get("shared", ())}
                        shared_groups = tuple(chain.shared_names(row["shared"], cfg) for row in registry.values()
                                              if row.get("enabled") and row.get("shared"))
                    except (OSError, ValueError, TypeError, RecursionError):
                        # Do not silently release any reservation on a failed read.
                        registry_ok = False
                        reserved, shared_roles = set(chain.ROLES[1:]), set(chain.ROLES)
                replacement = (proposal or {}).get("replace")
                trial_device = None
                if replacement:
                    # An uncommitted replacement is measurable but cannot
                    # carry a client route, even when the working path fails.
                    reserved = reserved | {replacement["role"]}
                    trial_device = names[chain.ROLES.index(replacement["role"])]
                available = route_candidates(policy, latency, reserved)
                temporary = None if proposal else priority.current(runtime, generation, now, cfg)
                if temporary and temporary["role"] in reserved:
                    temporary = None
                if restart_role in reserved or (restart_role and not restart.unused_by_groups(
                        profile or "primary", restart_role, BASE, runtime, generation)):
                    restart_role = None
                if test_token is not None and temporary != previous_priority:
                    temporary = None
                if temporary != previous_priority:
                    policy.reset_quality()
                    previous_priority = temporary
                    priority_applied = False
                preferred = preference(cfg)
                if preferred in reserved:
                    preferred = "auto"
                role = temporary["role"] if temporary else preferred
                preferred_name = names[chain.ROLES.index(role)] if role in chain.roles(names) else names[0]
                keep = (proposal or {}).get("keep")
                if keep in names and available[keep] is not None:
                    preferred_name = keep
                apply_now = (temporary is not None and not priority_applied and test_token is None
                             and available[preferred_name] is not None)
                policy.choose(available, now, 0 if apply_now else limits["recover"], preferred_name,
                              min_dwell=0 if apply_now else limits["min_dwell"],
                              limit=0 if temporary or keep else latency_limit(cfg),
                              loss=0 if temporary or keep else loss_limit(cfg), quality=quality, trial=test_token is not None,
                              network=None if temporary or keep else limits)
                if policy.active and limits["network_interval"]:
                    quality[policy.active]["bad_series"] = policy.series_count
                repairing = repair != last_repair
                last_repair = repair
                pause = bool(order and order.get("pause") is True and not (was_wan or installing or trial_job or proposal)
                             and path.stat().st_mtime_ns == generation
                             and restart.independent(profile or "primary", restart_role, BASE))
                target = (restart.prepare(policy, restart_role, available, allow_pause=pause)
                          if test_token is None and not trial_job and not proposal else None)
                # A later update must not remove rules from a running worker.
                installing = installing and netfilter.installing(BASE)
                forwarding = pbr.startup_policy(cfg, installing)
                with netfilter.snapshots():
                    if trial_job or drill.receipt:
                        drill.step(trial_job, runtime=runtime, path=path, generation=generation, cfg=cfg,
                                   active6=six.previous(cfg), policy=policy, preferred=preferred_name, latency=available,
                                   pids={n: t.child.pid for n, t in tunnels.items() if t.child and t.child.poll() is None},
                                   busy=bool(last_active != policy.active or installing or was_wan or test_token
                                             or temporary or requested or restart_role or repairing or last_error
                                             or set(names) != measured))
                    wan_until = wan_error = None
                    if (not attached and registry_ok and policy.active is None and not restart_role and not proposal and
                            measured == set(names) and
                            wan.eligible(cfg, windows, latency, FAILS, trial=bool(test_token or trial_job or installing))):
                        try:
                            wan_until = wan.activate(cfg, profile or "primary", names, BASE, generation)
                        except (OSError, ValueError, RuntimeError, TypeError, RecursionError):
                            wan_error = "Не удалось подтвердить аварийный WAN. Прямой выход заблокирован."
                    if wan_until:
                        active, pbr_ok, problem = None, True, None
                        policy.reason = "emergency"
                    else:
                        permit = (not attached and registry_ok and available.get(policy.active) is not None
                                  and not (order or installing or trial_job or proposal or test_token or drill.receipt))
                        forwarding = native.prepare(forwarding, generation, permit)
                        active, pbr_ok, problem = apply_route(forwarding, policy, available, active6=six.previous(cfg))
                        problem = problem or wan_error
                        cleanup_wan = bool(cleanup_wan or was_wan or wan_error)
                    if active != last_active:
                        policy.chosen_at = now if active else None
                    if problem and last_error != problem:
                        print("Ошибка PBR.", problem, flush=True)
                    last_error = problem
                    if (temporary and temporary.get("until_failure") and test_token is None
                            and (windows[preferred_name].failed >= FAILS or (active != preferred_name and
                                 (priority_applied or policy.reason == "routing" or not pbr_ok)))):
                        if priority.withdraw(runtime, temporary):
                            events.record("monitor", "priority.released", True, profile or "primary", BASE)
                        temporary = None
                    if temporary and apply_now and active == preferred_name:
                        priority_applied = True
                        if policy.reason in ("preferred", "available"):
                            policy.reason = "manual" if temporary.get("until_failure") else "temporary"
                    child = tunnels[active].child if active else None
                    pid = child.pid if child and child.poll() is None else None
                    status6 = six.reconcile(forwarding, active if pbr_ok else None, pid, pool)
                    exception = native.finish(forwarding, generation, active if pbr_ok and pid else None, names,
                                              status6.get("active"))
                    guard = None
                    if pbr_ok:
                        guard = pbr.kill_switch(forwarding, pbr.WAN if wan_until else active, names,
                                                active6=status6.get("active"))
                    if restart_role:
                        safe = restart.confirmed(target, active, pbr_ok, available, pause=pause,
                                                 guard=guard, status6=status6)
                        if safe:
                            safe = (path.stat().st_mtime_ns == generation
                                    and restart.unused_by_groups(profile or "primary", restart_role, BASE, runtime, generation)
                                    and (bool(active) or restart.independent(profile or "primary", restart_role, BASE)))
                        if safe:
                            tunnels[target].close()
                            latency[target] = None
                            windows[target] = ProbeWindow()
                            quality[target] = windows[target].details(now, "idle")
                            priority_applied = False
                        events.record("monitor", "restart." + restart_role, safe, profile or "primary", BASE)
                    if primary:
                        route_manager.reconcile(dict(cfg, _wan_lease=bool(wan_until), _active6=status6.get("active"),
                                                     _guard_confirmed=guard is True, _connection_group=attached,
                                                     _exit_live=tuple(n for n, t in tunnels.items()
                                                         if available.get(n) is not None and t.child is not None
                                                         and t.child.poll() is None and not test_token)),
                                                active, ips, pbr_ok=pbr_ok)
                        protected = (registry_ok and pbr_ok and guard is True and not
                                     (order or installing or drill.receipt or was_wan))
                        # Don't put a new POST on an idle socket of a failing
                        # tunnel. The route and all in-flight exchanges stay put.
                        expire_idle = (protected and active == last_active and active in measured
                                       and windows[active].stale_connections(now)
                                       and any(n != active and available.get(n) is not None for n in live))
                        # Only a verified hard failover may carry a DNS question
                        # that was still establishing TLS on the retired TUN.
                        failover = (protected and active in live and policy.reason == "unavailable"
                                    and last_active in measured and windows[last_active].offline(now))
                        dns_manager.reconcile(cfg, active, ips, failover=failover, expire_idle=expire_idle)
                if cleanup_wan and not wan_until:
                    try:
                        if pbr_ok:
                            wan.cleanup(cfg)
                            cleanup_wan = False
                        else:
                            wan.revoke(cfg)
                    except (OSError, RuntimeError):
                        problem = "Проверьте правила аварийного WAN."
                if active != last_active or was_wan != bool(wan_until) or (active and pid != last_identity):
                    if last_active:
                        observer.retire_doh(last_active, quality)
                        forget_ipv4(addresses[last_active], cfg,
                                    shared=(chain.role_for(names, last_active) in shared_roles or has_pins(cfg, profile)))
                    label = "WAN" if wan_until else active
                    print("Активный канал", label or "отсутствует", flush=True)
                    why = (policy.reason or "routing") if pbr_ok else "routing"
                    history.append(events.switch_entry(names, "WAN" if was_wan else last_active,
                                                       label, why, quality, role))
                    history = history[-50:]
                    target = "wan" if wan_until else (chain.role_for(names, active) or "blocked")
                    events.record("monitor", "switch." + target + "." + history[-1]["reason"],
                                  bool(active or wan_until), profile or "primary", BASE)
                    was_wan = bool(wan_until)
                    last_active, last_identity = active, pid
                pids = {n: t.child.pid for n, t in tunnels.items() if t.child and t.child.poll() is None}
                confirmed_down = []
                if registry_ok and not (proposal or test_token or trial_job or installing or order):
                    confirmed_down = [n for n in names if n in measured and n in pids and windows[n].offline(now)]
                telemetry_snapshot = sampler.sample(pids)
                save(runtime / "state.json", {"active": active, "wan_until": wan_until, "ipv6": status6, "latency": latency,
                                         "probe_failures": probe_failures, "pbr_ok": pbr_ok, "kill_switch": guard,
                                         "vision_pending": installing, "connection_group": attached,
                                         "failure_streak": {n: windows[n].failed for n in names},
                                         "confirmed_down": confirmed_down,
                                         "quality": quality, "repaired": repair if pbr_ok else None,
                                         "probe_totals": {n: window.counters() for n, window in windows.items()},
                                         "pids": pids, "history": history,
                                         "mtu_actual": {n: t.actual_mtu() for n, t in tunnels.items()},
                                         "telemetry": telemetry_snapshot, "counter_ids": sampler.counter_ids(),
                                         "switch_trial": drill.result(active, pbr_ok, guard),
                                         "mtu_test": test_token,
                                         "mtu_device": effective.get("_mtu_probe_device") if test_token else None,
                                         "temporary_priority": temporary,
                                         "dns": dns_manager.status() if primary else None,
                                         "routing": route_manager.status() if primary else None,
                                         # Borrowers can keep using unchanged physical PIDs until
                                         # the first sample after commit or cancellation.
                                         "trial_device": trial_device,
                                         "role_snapshots": ([proposal["expected"], chain.revision(cfg)]
                                                            if primary and proposal and ("role" in proposal or replacement)
                                                            else None),
                                         "stamp": time.monotonic(), "generation": generation,
                                         "native_error": native.error, **exception})
                if primary and restoring:
                    with switch.lock:
                        if switch.plan is None and restoring["phase"] != "failed":
                            (RUN / traffic_mode.STATUS).unlink(missing_ok=True)
                        restoring = None
                stop.wait(max(0.1, INTERVAL - (time.monotonic() - start)))
        finally:
            observer.close()
            stop.set()
            if connection_worker:
                connection_worker.join(timeout=4)
            if counter:
                counter.join(timeout=8)
            if mqtt_worker:
                mqtt_worker.join(timeout=2)
            if report_worker:
                report_worker.join(timeout=3)
            if export_worker:
                export_worker.join(timeout=3)
            if workers:
                workers.close()
            if dns_manager:
                dns_manager.close()
            # Existing routing guards stay in place; closing all TUNs and
            # the PBR blackhole prevents forced traffic using the WAN.
            if cfg:
                try:
                    pbr.reconcile(cfg, None, names)
                    six.close(cfg)
                    if was_wan:
                        wan.cleanup(cfg)
                except (RuntimeError, OSError) as exc:
                    print("Не удалось проверить блокировку PBR.", exc, flush=True)
                finally:
                    native.close(cfg)
            for tunnel in tunnels.values():
                tunnel.close()
            (runtime / "state.json").unlink(missing_ok=True)
    if primary and switch.plan is not None and not shutdown.is_set():
        # All tunnel workers and the DNS proxy are now stopped. The local
        # control socket, the separate HTTPS service and WAN protection stay up.
        switch.hold()
        if not shutdown.is_set():
            # Start a fresh monitoring pass without inheriting background jobs,
            # stale DNS pools or failover counters. Keep the systemd main PID.
            entry = Path(__file__).resolve().parents[1] / "ctl.py"
            os.execv(sys.executable, [sys.executable, "-IB", str(entry), "run"])
