"""A bounded failure drill. Only the monitor may commit a real route change."""
import re
import secrets
import time

from . import chain, config, pbr, priority, profiles, telemetry, wan

FILE = "switch-test.json"
TTL = 45
NOT_READY = "Для проверки нужны активный приоритетный канал, доступный резерв и подтверждённая защита PBR."
BUSY = "Завершите ручной приоритет, подбор MTU или предыдущую проверку переключения."
CHANGED = "Условия переключения изменились. Проверьте текущий маршрут и повторите проверку готовности."
TIMEOUT = "Монитор не подтвердил переключение вовремя. Проверьте текущий маршрут."


def _select(names, active, preferred, latency):
    if (active not in names or active != preferred or latency.get(active) is None):
        raise ValueError(NOT_READY)
    target = next((name for name in names if name != active and latency.get(name) is not None), None)
    if not target:
        raise ValueError(NOT_READY)
    return target


def _identity(generation, source, target, pids):
    """Tie confirmation to the actual processes, interfaces and profile revision."""
    binding = [generation]
    for name in (source, target):
        pid = pids.get(name)
        if type(pid) is not int or pid <= 0:
            raise ValueError(NOT_READY)
        process = telemetry.safe(telemetry.process, pid)
        interface = telemetry.safe(telemetry.interface, name)
        if not process or not interface:
            raise ValueError(NOT_READY)
        binding.append((name, process[0], interface[0]))
    return chain.revision(binding)[:24]


def _protected(cfg, active, names, active6):
    try:
        return (pbr.effective_route(cfg, active) and
                pbr.kill_switch(cfg, active, names, active6=active6) is True)
    except (RuntimeError, ValueError, OSError):
        return False


def pending(runtime, generation, now):
    try:
        job = config.read(runtime / FILE, {})
        if (job.get("generation") == generation
                and config.request_current(job.get("started"), now, TTL)
                and re.fullmatch("[0-9a-f]{32}", job.get("id", ""))
                and re.fullmatch("[0-9a-f]{24}", job.get("ticket", ""))):
            return job
    except (OSError, ValueError, AttributeError, TypeError, RecursionError):
        pass
    return None


def _simulate(policy, latency, now, source):
    simulated = latency.copy()
    simulated[source] = None
    return policy.choose(simulated, now, 0, source)


def _preview(slot):
    from . import diagnostics, monitor

    cfg, state, generation, _ = diagnostics.channel("main", slot)
    path, runtime = diagnostics.locations(slot)
    names = chain.names(slot, cfg)
    active = state.get("active")
    preferred = config.preference(cfg)
    preferred = names[0] if preferred == "auto" else chain.device(slot, preferred, cfg)
    now = time.monotonic()
    if (state.get("mtu_test") or state.get("temporary_priority") or state.get("vision_pending")
            or priority.current(runtime, generation, now, cfg) or pending(runtime, generation, now)):
        raise ValueError(BUSY)
    if (wan.leased(state) or state.get("pbr_ok") is not True or state.get("kill_switch") is not True
            or not cfg.get("main")):
        raise ValueError(NOT_READY)
    latency = state.get("latency", {})
    if slot == "primary":
        latency = profiles.eligible(latency, profiles.route_only(profiles.read_registry(path.parent)), names)
    target = _select(names, active, preferred, latency)
    test = monitor.Failover(names)
    test.active = active
    for tick in range(monitor.FAILS):
        _simulate(test, latency, now + tick * monitor.INTERVAL, active)
    if (test.active != target or not _protected(cfg, active, names, state.get("ipv6", {}).get("active"))
            or path.stat().st_mtime_ns != generation):
        raise ValueError(NOT_READY)
    ticket = _identity(generation, active, target, state.get("pids", {}))
    limits = config.checks(cfg)
    return dict(mode="preview", source=chain.role_for(names, active), target=chain.role_for(names, target),
                cycles=monitor.FAILS, recover=limits["recover"], min_dwell=limits["min_dwell"],
                ticket=ticket), generation, target


def preview(slot="primary"):
    return _preview(slot)[0]


def run(slot, ticket, progress=lambda message: None):
    from . import core, diagnostics, monitor

    path, runtime = diagnostics.locations(slot)
    with (core._lock(config.BASE / "install.lock", False),
          core._lock(monitor.mtu_request(config.BASE, slot).with_suffix(".lock")),
          core._lock(runtime / ".switch-test.lock")):
        with core._lock(config.BASE / ".config.lock"):
            result, generation, target = _preview(slot)
            if result.pop("ticket") != ticket:
                raise ValueError(CHANGED)
            job = dict(id=secrets.token_hex(16), started=time.monotonic(), generation=generation, ticket=ticket)
            config.save(runtime / FILE, job)
        try:
            last = 0
            while config.request_current(job["started"], time.monotonic(), TTL):
                if path.stat().st_mtime_ns != generation:
                    raise ValueError(CHANGED)
                state = config.read(runtime / "state.json", {})
                receipt = state.get("switch_trial") or {}
                if receipt.get("id") == job["id"] and state.get("generation") == generation:
                    if receipt.get("status") == "switched":
                        cfg, fresh, rev, _ = diagnostics.channel("main", slot)
                        if (rev != generation or fresh.get("active") != target or fresh.get("pbr_ok") is not True
                                or fresh.get("kill_switch") is not True or fresh.get("latency", {}).get(target) is None
                                or not _protected(cfg, target, chain.names(slot, cfg), fresh.get("ipv6", {}).get("active"))):
                            raise ValueError(CHANGED)
                        return dict(result, mode="switched")
                    if receipt.get("status") != "checking":
                        raise ValueError(CHANGED)
                    if receipt["cycles"] > last:
                        last = receipt["cycles"]
                        progress("Проверяю оба канала и защиту PBR…")
                time.sleep(0.35)
            raise ValueError(TIMEOUT)
        finally:
            if config.read(runtime / FILE, {}).get("id") == job["id"]:
                (runtime / FILE).unlink(missing_ok=True)


class Trial:
    """Keep simulated failures outside the live counters and quality windows."""

    def __init__(self):
        self.receipt = None
        self.policy = None

    def step(self, job, *, runtime, path, generation, cfg, active6, policy, preferred, latency, pids, busy):
        if not job:
            self.receipt = self.policy = None
            return
        if not self.receipt or self.receipt["id"] != job["id"]:
            self.receipt = dict(id=job["id"], cycles=0, status="checking")
            self.policy = type(policy)(policy.names)
            self.policy.active = policy.active
        elif self.receipt["status"] != "checking":
            return

        source = policy.active
        try:
            if (busy or policy.reason or policy.failed or policy.degraded or self.policy.names != policy.names
                    or self.policy.active != source):
                raise ValueError(CHANGED)
            target = _select(policy.names, source, preferred, latency)
            if (not _protected(cfg, source, policy.names, active6)
                    or _identity(generation, source, target, pids) != job["ticket"]):
                raise ValueError(CHANGED)
            now = time.monotonic()
            if (pending(runtime, generation, now) != job or path.stat().st_mtime_ns != generation
                    or priority.current(runtime, generation, now, cfg)):
                raise ValueError(CHANGED)
            chosen = _simulate(self.policy, latency, now, source)
            self.receipt["cycles"] += 1
            if chosen == source:
                return
            # The operator can cancel or time out during the last check. Never
            # copy a simulated choice into the live policy after that point.
            if (chosen != target or self.policy.reason != "unavailable"
                    or pending(runtime, generation, now) != job or path.stat().st_mtime_ns != generation):
                raise ValueError(CHANGED)
            now = time.monotonic()
            if not config.request_current(job["started"], now, TTL):
                raise ValueError(CHANGED)
        except (ValueError, OSError):
            self.receipt["status"] = "cancelled"
            return

        policy.active = target
        policy.failed = 0
        policy.reset_quality()
        policy.chosen_at = now
        policy.reason = "test"
        self.receipt["status"] = "switched"

    def result(self, active, pbr_ok, guard):
        if self.receipt and self.receipt["status"] == "switched":
            if active != self.policy.active or not pbr_ok or guard is not True:
                self.receipt["status"] = "cancelled"
        return self.receipt
