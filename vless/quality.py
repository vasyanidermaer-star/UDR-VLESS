"""Independent, bounded TLS series and a real DoH check over a selected TUN."""
import fcntl
import statistics
import subprocess
import threading
import time
from collections import Counter

QUAD9 = "https://9.9.9.9/dns-query"


def selection(cfg, index):
    """Resolve the compatibility group only for the physical tunnel owner."""
    from . import config
    if index == 4 and "compat_targets" in cfg:
        return config.probe_addresses(cfg["compat_targets"])
    return index


def targets(index):
    from .monitor import TARGETS
    if isinstance(index, tuple):
        from . import config
        known = dict(zip(("1.1.1.1", "8.8.8.8", "9.9.9.9"), (*TARGETS, QUAD9)))
        return tuple(known.get(ip, "https://" + ip + "/") for ip in config.probe_addresses(list(index)))
    return (TARGETS, TARGETS[::-1], TARGETS[:1], TARGETS[1:], (*TARGETS, QUAD9), (QUAD9,))[index]


def target_group(base, slot, action, addresses=None):
    """Admin CLI. A changed destination group starts a new health window."""
    from . import chain, config, profiles, versions
    if slot not in chain.SLOTS or action not in ("status", "set", "reset"):
        raise ValueError("Выберите профиль и действие.")
    primary = slot == "primary"
    path = base / ("config.json" if primary else profiles.REGISTRY)
    with (base / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_SH if action == "status" else fcntl.LOCK_EX)
        registry = {} if primary else profiles.read_registry(base)
        entry = config.read(path, {}) if primary else registry.get(slot, {})
        if "shared" in entry:
            if action != "status":
                raise ValueError("Для общих каналов задайте адреса проверки в основном профиле.")
            entry = config.read(base / "config.json", {})
            slot = "primary"
        if not config.configured(entry):
            raise ValueError("Сначала настройте VLESS в выбранном профиле.")
        changed = dict(entry)
        if action == "set":
            changed.update(check_target=4, compat_targets=list(config.probe_addresses(addresses)))
        elif action == "reset":
            changed.pop("compat_targets", None)
        value = config.checks(changed)["check_target"]
        if changed != entry:
            versions.remember(base, slot, entry, changed)
            config.save(path, changed if primary else {**registry, slot: changed})
        return dict(owner=slot, selected=value, custom="compat_targets" in changed,
                    group=changed.get("compat_targets", ["1.1.1.1", "8.8.8.8", "9.9.9.9"]))


def series(name, count, target, stop):
    """Xray can acknowledge a local SYN. Require an authenticated remote reply.

    A certificate error proves that the peer responded. It invalidates the
    estimate instead of inflating the fraction of failed connections.
    """
    from . import monitor
    urls = (target,) if isinstance(target, str) else target
    stages = Counter()
    timings = []
    for i in range(count):
        if stop.is_set():
            return None
        start = time.monotonic()
        try:
            monitor.https_status(name, urls[i % len(urls)], tls_only=True)
        except monitor._ProbeError as exc:
            stages[exc.stage] += 1
        except (ValueError, OSError):
            stages["probe_unknown"] += 1
        else:
            timings.append(max(1, round((time.monotonic() - start) * 1000)))
    failed = stages["tcp_connect"] + stages["tls_handshake"]
    valid = len(timings) + failed == count
    return dict(samples=count, destinations=len(urls), failed=failed, valid=valid, stages=dict(stages),
                loss_pct=round(100 * failed / count, 1) if valid else None,
                median_ms=round(statistics.median(timings)) if timings else None)


def doh(name, settings=None, stop=None):
    """Check the actual DoH pair when the active tunnel serves the DNS proxy."""
    from .diagnostics import doh_probe, resolver_checks
    start = time.monotonic()
    checks = {}
    try:
        if settings:
            checks = resolver_checks(name, {"dns": settings}, stop=stop)
        if stop is not None and stop.is_set():
            return None
        ok = all(not v["error"] for v in checks.values()) if checks else bool(doh_probe(name))
    except (ValueError, OSError, subprocess.SubprocessError):
        ok = False
    result = dict(ok=ok, ms=max(1, round(1000 * (time.monotonic() - start))))
    if checks:
        result["resolvers"] = checks
    return result


class Background:
    """One outstanding job of each type per device. No blocking on the health path."""
    def __init__(self):
        self.pending = {}
        self.due = {}
        self.latest = {}
        self.identity = {}
        self.offset = {}

    def _drop(self, key):
        if key in self.pending:
            task, stop = self.pending.pop(key)
            stop.set()
            task.cancel()
        for store in (self.identity, self.due, self.latest, self.offset):
            store.pop(key, None)

    def close(self):
        for key in list(self.identity):
            self._drop(key)

    def retire_doh(self, name, views):
        """Do not show the previous active channel's sample after a switch."""
        self._drop((name, "doh"))
        views.get(name, {}).pop("doh", None)

    def sample(self, pool, now, options, devices, active, views, *, dns=None):
        # The identity includes the config window and Xray PID. Device names
        # can survive reconfiguration and cannot establish sample ownership.
        desired = {}
        for name, identity in devices.items():
            if options["network_interval"]:
                desired[name, "network"] = (identity, options["network_interval"])
            if options["doh_check"] and name == active:
                desired[name, "doh"] = (identity, 60)
        for key, identity in list(self.identity.items()):
            if key not in desired or desired[key][0] != identity:
                self._drop(key)
        for key, (identity, interval) in desired.items():
            self.identity[key] = identity
            name, kind = key
            if key in self.pending and self.pending[key][0].done():
                job, _ = self.pending.pop(key)
                try:
                    value = job.result()
                except Exception:
                    # An optional diagnostic must never take down the supervisor.
                    value = None
                # Time in the queue is part of the age of a series. A delayed
                # result must not make an old alternative look newly healthy.
                started = self.due[key] - interval
                if value and 0 <= now - started <= interval + 15:
                    self.latest[key] = dict(value, stamp=started, interval=interval)
                else:
                    self.latest.pop(key, None)
            if key in self.latest:
                age = now - self.latest[key]["stamp"]
                if 0 <= age <= interval + 15:
                    views[name][kind] = dict(self.latest[key], age_seconds=round(age))
            if key in self.pending or self.due.get(key, 0) > now:
                continue
            stop = threading.Event()
            if kind == "doh":
                job = pool.submit(doh, name, dns.copy(), stop) if dns else pool.submit(doh, name)
            else:
                urls = targets(options["check_target"])
                count = options["network_samples"]
                if len(urls) >= 3 or isinstance(options["check_target"], tuple):
                    # In compat each of the three sites gets one TLS handshake.
                    # Rotate any remainder when a custom count is not divisible by three.
                    offset = self.offset.get(key, 0)
                    target = urls[offset:] + urls[:offset]
                    self.offset[key] = (offset + count) % len(urls)
                else:
                    target = urls[-1] if views[name].get("last_fallback") else urls[0]
                job = pool.submit(series, name, count, target, stop)
            self.pending[key] = job, stop
            self.due[key] = now + interval


def verdict(row, options, now):
    """Return whether degraded, healthy for recovery, and a distinct sample id."""
    if not options or not options["network_interval"] or not (options["network_loss"] or options["network_ms"]):
        return False, True, None
    data = row.get("network") or {}
    stamp = data.get("stamp")
    if (not data.get("valid") or type(stamp) not in (int, float)
            or not 0 <= now - stamp <= options["network_interval"] + 15):
        return False, False, None
    errors, total, ms = data["failed"], data["samples"], data["median_ms"]
    pct, limit = options["network_loss"], options["network_ms"]
    bad = bool((pct and errors * 100 >= pct * total) or
               (limit and ms is not None and ms >= limit))
    # One missing site out of three is below 40%. The normal 20% hysteresis
    # would round the return threshold down to zero failures for three probes.
    loss_ok = (errors * 100 < pct * total if data.get("destinations") == 3 and total == 3
               else errors * 100 <= pct * total * 0.8)
    healthy = ((not pct or loss_ok)
               and (not limit or ms is not None and ms <= limit * 0.8))
    return bad, healthy, stamp
