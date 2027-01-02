"""An explicit manual pause of all VLESS paths for the current controller lifetime.

The trusted controller owns the request in memory. A file under /run reports
progress to the panel, but neither a saved file nor a restart can grant access.
"""
from dataclasses import dataclass
import secrets
import shutil
import threading
import time

from . import (chain, cloud_dns, config, core, direct_rules, events, ipv6, netfilter,
               pbr, profiles, roles, routeconfig, routing, switch_trial, wan)

STATUS = "traffic-mode.json"
CHANGED = "Состав профилей или состояние маршрутов изменились. Обновите сведения."
BUSY = "Завершите тест или обслуживание и повторите переключение."
PAUSED = "Сначала включите VPN на странице «Обзор»."
INVALID = "Повторите проверку режима трафика и подтвердите выбор."
NOT_READY = "Проверьте привязки UniFi, локальные сети и обычный выход WAN."
_ERRORS = (ValueError, RuntimeError, OSError, TypeError, KeyError, RecursionError, AttributeError)


def validate(fields):
    if not isinstance(fields, dict):
        raise ValueError(INVALID)
    if not fields:
        return  # inspect only
    if not isinstance(fields.get("expected"), str) or not chain.HASH.fullmatch(fields["expected"]):
        raise ValueError(INVALID)
    if fields.get("mode") == "vpn" and set(fields) == {"mode", "expected"}:
        return
    if (fields.get("mode") != "direct" or set(fields) != {"mode", "expected", "confirm_direct"}
            or fields["confirm_direct"] is not True):
        raise ValueError(INVALID)


def status(runtime):
    """Expose no addresses or authorization data, and never trust an expired lease."""
    try:
        row = config.read_settings(runtime / STATUS, limit=1024, default={}, error=INVALID)
        if not row:
            return None
        now = time.monotonic()
        age = now - row["stamp"]
        phase = row["phase"]
        if not 0 <= age < 120 or phase not in ("pausing", "direct", "resuming", "failed"):
            return None
        if phase == "direct" and not 0 < row["until"] - now <= direct_rules.LEASE:
            return {"phase": "expired"}
        return dict(phase=phase, count=config.integer(row["count"], 1, len(chain.SLOTS), "PBR"),
                    cloud_pending=row.get("cloud_pending") is True)
    except _ERRORS:
        return {"phase": "expired"}


def paused():
    return (status(config.RUN) or {}).get("phase") in ("pausing", "direct", "resuming", "expired")


@dataclass
class Plan:
    expected: str
    rows: dict
    interfaces: list

    def public(self):
        return dict(mode="vpn", expected=self.expected,
                    rails=[r["rail"] for r in self.rows.values()],
                    disabled=[r["rail"] for r in self.rows.values() if r.get("enabled") is False],
                    wan=self.rows["primary"]["wan"])


def _revision(base):
    return [(base / f).stat().st_mtime_ns if (base / f).exists() else None
            for f in ("config.json", profiles.REGISTRY)]


def review(base, runtime, nonce):
    from . import app_jobs, core_jobs, maintenance, monitor, service_jobs
    if not shutil.which("ipset"):
        raise ValueError("Для временного прямого выхода нужен ipset.")
    if (any((base / name).exists() for name in (core.PENDING, maintenance.FILE))
            or any((job or {}).get("running") for job in
                   (app_jobs.last(base), core_jobs.last(base), service_jobs._last(base)))):
        raise ValueError(BUSY)
    revision = _revision(base)
    cfg = config.read(base / "config.json", {})
    if not config.configured(cfg):
        # A new installation can have a valid, guarded Rail but no assigned
        # tunnels yet. Never allow a half-configured pair or an unguarded Rail.
        if (any(cfg.get(role) != "" for role in config.ROLES) or cfg.get("standbys")
                or cfg.get("ips") or cfg.get("single") or not cfg.get("rail")
                or not pbr.verified_forwarding(cfg, None, chain.names("primary", cfg))):
            raise ValueError(NOT_READY)
    rails = pbr.discover()
    rows = {}
    registry = profiles.read_registry(base)
    for slot, entry in (("primary", cfg), *sorted(registry.items())):
        if entry.get("enabled") is False and not pbr.rail_in_use(entry):
            continue
        binding = pbr._validate(entry)
        if (pbr.detect(entry["rail"], snapshot=rails) != binding or binding["wan"] != cfg["wan"]
                or any(profiles.overlaps(other, binding) for other in rows.values())):
            raise ValueError(NOT_READY)
        pbr.require_dedicated(binding)
        ipv6.policy(entry, slot, check_only=True)
        worker = runtime if slot == "primary" else runtime / ("profile-" + slot)
        generation = revision[0 if slot == "primary" else 1]
        now = time.monotonic()
        if (roles.pending(worker, generation, now) or switch_trial.pending(worker, generation, now)
                or config.read(monitor.mtu_request(base, slot), {}).get("deadline", 0) > now):
            raise ValueError(BUSY)
        rows[slot] = entry
    bridges, extras, _, missing = routing.local_routes(cfg, routeconfig.normalize(cfg.get("routing")))
    interfaces = sorted(set(bridges) | {dev for dev, _ in extras})
    if missing or not interfaces or cfg["wan"] in interfaces or _revision(base) != revision:
        raise ValueError(NOT_READY)
    gateway = wan.gateway(cfg)
    return Plan(chain.revision([nonce, revision, rows, interfaces, gateway]), rows, interfaces)


class Switch:
    def __init__(self, base, runtime, stop, shutdown):
        self.base, self.runtime = base, runtime
        self.stop, self.shutdown = stop, shutdown
        self.nonce = secrets.token_hex(16)
        self.resume = threading.Event()
        self.plan = None
        self.lock = threading.Lock()
        self.phase = "vpn"

    def _publish(self, phase, until=0, cloud_pending=False):
        config.save(self.runtime / STATUS, dict(phase=phase, stamp=time.monotonic(), until=until,
                                              count=len(self.plan.rows), cloud_pending=cloud_pending))
        self.phase = phase

    def _preview(self):
        return review(self.base, self.runtime, self.nonce)

    def request(self, fields):
        validate(fields)
        with self.lock:
            if self.shutdown.is_set():
                raise ValueError(BUSY)
            if self.plan:
                expected = chain.revision([self.nonce, self.plan.expected, "revoke"])
                if fields:
                    if fields["mode"] != "vpn" or fields["expected"] != expected:
                        raise ValueError(CHANGED)
                    self.resume.set()
                    self._publish("resuming")
                return dict(mode=self.phase, expected=expected)
            if self.stop.is_set() or fields.get("mode", "direct") != "direct":
                raise ValueError(CHANGED)
            try:
                with core._lock(self.base / "install.lock", False), core._lock(self.base / ".config.lock", False):
                    plan = self._preview()
                    if not fields:
                        return plan.public()
                    if fields["expected"] != plan.expected:
                        raise ValueError(CHANGED)
                    if not events.record("monitor", "traffic.pause", True, directory=self.base):
                        raise ValueError("Не удалось записать запрос в журнал.")
                    self.plan = plan
                    try:
                        self._publish("pausing")
                    except OSError:
                        self.plan = None
                        raise
                    self.stop.set()
                    return dict(mode=self.phase)
            except ValueError:
                raise
            except _ERRORS:
                raise ValueError(NOT_READY) from None

    def _check(self):
        if self._preview().expected != self.plan.expected:
            raise ValueError(CHANGED)
        for key, cfg in self.plan.rows.items():
            if not pbr.verified_forwarding(cfg, None, chain.names(key, cfg)):
                raise ValueError(NOT_READY)

    def _ending(self):
        return self.shutdown.is_set() or self.resume.is_set()

    def hold(self):
        """Called only after the DNS proxy, workers and Xray clients have stopped."""
        lease = direct_rules.Lease()
        failed = False
        try:
            with core._lock(self.base / "install.lock", False):
                if self._ending():
                    return
                with core._lock(self.base / ".config.lock", False), netfilter.snapshots():
                    if self._preview().expected != self.plan.expected:
                        raise ValueError(CHANGED)
                    for key, cfg in self.plan.rows.items():
                        pbr.reconcile(cfg, None, chain.names(key, cfg))
                    self._check()
                    pending = lease.prepare([row["mark"] for row in self.plan.rows.values()],
                                            self.plan.interfaces, self.plan.rows["primary"]["wan"])
                while not self._ending():
                    with core._lock(self.base / ".config.lock", False), netfilter.snapshots():
                        self._check()
                        if pending:
                            pending = cloud_dns.sync()
                        with self.lock:
                            if self._ending():
                                break
                            lease.renew()
                            if self.phase != "direct":
                                events.record("monitor", "traffic.direct", True, directory=self.base)
                            self._publish("direct", lease.until, bool(pending))
                    self.resume.wait(4)
        except _ERRORS as exc:
            failed = True
            print("UDR-VLESS: direct mode cancelled:", type(exc).__name__, flush=True)
        finally:
            try:
                lease.close()
            except _ERRORS:
                failed = True
                print("UDR-VLESS: confirm removal of temporary traffic rules.", flush=True)
            with self.lock:
                self._publish("failed" if failed else "resuming")
            events.record("monitor", "traffic.vpn", not failed, directory=self.base)
