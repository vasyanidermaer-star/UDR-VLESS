"""Independent UniFi policy using the primary worker's existing Xray channels.

Only the owner starts, tests, rotates and stops TUNs. A borrower owns its
own routing table, failover state, IPv6 source, guard and priority mailbox.
No credentials, Xray subprocesses or per-device traffic counters are copied.
"""
from concurrent.futures import ThreadPoolExecutor
import math
import time
from typing import NamedTuple

from . import chain, config, events, guard_policy, ipv6, netfilter, pbr, priority, profiles, wan

STALE = "Нет свежего подтверждения общего канала. Обновите состояние и повторите проверку."


class ProbeRef(NamedTuple):
    """Local role, physical role and the two independent monitor generations."""
    slot: str
    requested: str
    role: str
    owner_role: str
    device: str
    generation: int
    owner_generation: int
    pid: int

    def check(self, base=None, runtime=None):
        if probe_ref(self.slot, self.requested, base, runtime) != self:
            raise ValueError(STALE)


def probe_ref(slot, role, base=None, runtime=None):
    """Translate a read-only tool selection. Never use for a restart or an MTU trial."""
    if slot not in profiles.IDS:
        return None
    base = config.BASE if base is None else base
    runtime = config.RUN if runtime is None else runtime
    path = base / profiles.REGISTRY
    generation = path.stat().st_mtime_ns if path.exists() else None
    row = profiles.read_registry(base).get(slot, {})
    if "shared" not in row:
        return None
    names = chain.names(slot, row, base=base)
    state = config.read(runtime / ("profile-" + slot) / "state.json", {})
    now = time.monotonic()
    if (row.get("enabled") is not True or not isinstance(state, dict) or state.get("shared") is not True
            or state.get("shared_order") != row["shared"]
            or state.get("generation") != generation or not config.request_current(state.get("stamp"), now, 25)):
        raise ValueError(STALE)
    local = chain.role_for(names, state.get("active")) if role == "active" else role
    if local not in chain.roles(names) or (role == "active" and state.get("pbr_ok") is not True):
        raise ValueError(STALE)
    i = chain.ROLES.index(local)
    name = names[i]
    source = owner_snapshot(base, runtime, now, names)
    pid = source["pids"].get(name)
    if (not pid or state.get("owner_generation") != source["owner_generation"]
            or not isinstance(state.get("pids"), dict) or state["pids"].get(name) != pid
            or path.stat().st_mtime_ns != generation):
        raise ValueError(STALE)
    return ProbeRef(slot, role, local, row["shared"][i], name, generation, source["owner_generation"], pid)


def owner_snapshot(base, runtime, now, names, *, routing=False):
    path = base / "config.json"
    version = path.stat().st_mtime_ns
    owner = config.read(path)
    state = config.read(runtime / "state.json", {})
    stamp = state.get("stamp") if isinstance(state, dict) else None
    # An exchange keeps the physical processes. A subscription trial only
    # changes one idle TUN. Allow routing on the other devices until commit.
    # User probes, fresh WAN consent and new diagnostics still need a final sample.
    snapshots = state.get("role_snapshots") if isinstance(state, dict) else None
    exchanging = (routing and isinstance(snapshots, list) and len(snapshots) == 2
                  and state.get("trial_device") not in names and isinstance(state.get("generation"), str)
                  and chain.revision(owner) in snapshots)
    if (type(stamp) not in (int, float) or not 0 <= now - stamp <= 25
            or (not exchanging and state.get("generation") != version) or path.stat().st_mtime_ns != version
            or not config.configured(owner)
            or state.get("mtu_test") and (state.get("mtu_device") not in chain.names("primary", owner)
                                          or state["mtu_device"] in names)):
        raise ValueError("Нет свежего состояния общих каналов.")
    # Do not reuse a positive sample from a different role or a dead worker.
    physical = chain.names("primary", owner)
    vision = [name for name, server in zip(physical, chain.servers(owner))
              if name in names and server.get("flow") == "xtls-rprx-vision"]
    pids, latency, quality, actual, failures = {}, dict.fromkeys(names), {}, {}, {}
    for dev in names:
        if dev not in physical:
            continue
        pid = state.get("pids", {}).get(dev)
        if type(pid) is not int or pid < 1:
            sample = state.get("quality", {}).get(dev)
            if isinstance(sample, dict) and sample.get("source") in ("queued", "starting"):
                quality[dev] = {"source": sample["source"]}
            continue
        pids[dev] = pid
        ms = state.get("latency", {}).get(dev)
        if type(ms) in (int, float) and math.isfinite(ms) and ms >= 0:
            latency[dev] = ms
        quality[dev] = state.get("quality", {}).get(dev, {})
        actual[dev] = state.get("mtu_actual", {}).get(dev)
        failures[dev] = state.get("failure_streak", {}).get(dev, 0)
    down = state.get("confirmed_down")
    confirmed = (not exchanging and isinstance(down, list) and now - stamp <= 10
                 and not (state.get("mtu_test") or state.get("vision_pending"))
                 and all(n in pids and n in down and n in state.get("latency", {})
                         and state["latency"][n] is None and quality[n].get("source") == "https"
                         for n in names))
    return dict(owner_generation=version, owner_stamp=stamp, latency=latency, quality=quality,
                exchanging=exchanging,
                confirmed_outage=confirmed,
                owner_interval=config.checks(owner)["network_interval"],
                shared_vision=vision, pids=pids, mtu_actual=actual, failure_streak=failures)


class Session:
    def __init__(self, slot, base, runtime):
        profiles.layout(slot)
        self.slot, self.base, self.runtime = slot, base, runtime
        self.worker = runtime / ("profile-" + slot)
        self.worker.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = base / profiles.REGISTRY
        self.six = ipv6.Manager(slot, self.worker, base=base)
        self.physical, self.addresses = chain.layout("primary", count=chain.LIMIT)
        self.policy = self.cfg = self.previous = self.sample = self.manual = None
        self.history = []
        self.exchanging = False
        self.was_wan = False
        self.native = guard_policy.Session(base, slot)
        self.cleanup_wan = (base / wan.FILE).exists()

    def step(self, pool, now):
        from . import monitor, roles

        version = self.path.stat().st_mtime_ns
        cfg = profiles.read_registry(self.base).get(self.slot)
        if not cfg or "shared" not in cfg:
            return False
        if self.path.stat().st_mtime_ns != version:
            return True
        proposal = roles.pending(self.worker, version, now)
        owner = config.read(self.base / "config.json", {}) if proposal else None
        trial_config = roles.proposed_if_current(cfg, proposal, owner)
        if trial_config is not None:
            cfg = trial_config
        else:
            proposal = None
        generation = proposal["ticket"] if proposal else version
        names = chain.names(self.slot, cfg, base=self.base)
        if self.cfg and pbr._validate(self.cfg) != pbr._validate(cfg):
            raise ValueError("Изменилась привязка маршрута с общими каналами.")
        if self.policy is None or names != self.policy.names:
            if self.policy and set(names) == set(self.policy.names):
                self.policy = self.policy.reordered(names)
            else:
                if self.cfg:
                    self.six.close(self.cfg)
                # Withdraw a formerly selected TUN even if removed from the order.
                pbr.reconcile(cfg, None, self.physical)
                self.policy = monitor.Failover(names)
            self.six.names = names
            self.manual = self.sample = None
        if self.cfg and config.checks(self.cfg) != config.checks(cfg):
            self.policy.reset_quality()
            self.sample = None
        self.cfg = cfg
        if not proposal:
            priority.reconcile(self.worker, cfg)
        manual = priority.current(self.worker, version, now, cfg) if cfg["enabled"] and not proposal else None
        try:
            if not cfg["enabled"]:
                raise ValueError
            source = owner_snapshot(self.base, self.runtime, now, names, routing=True)
        except (ValueError, KeyError, TypeError, RecursionError, AttributeError, OSError):
            source = dict(latency=dict.fromkeys(names), quality={}, pids={}, mtu_actual={},
                          failure_streak={}, shared_vision=[], owner_generation=None, owner_stamp=None)
        policy = self.policy
        latency = source["latency"]
        key = source["owner_generation"], source["owner_stamp"]
        if policy.active not in source["pids"]:
            policy.active = None
            policy.reset_quality()
        if self.sample and self.sample[0] != key[0]:
            if not (self.exchanging or source.get("exchanging")):
                policy.active = None
            policy.reset_quality()
        self.exchanging = source.get("exchanging", False)
        if key != self.sample or self.manual != manual:
            limits = config.checks(cfg)
            choice = manual["role"] if manual else "main"
            wanted = names[chain.ROLES.index(choice)] if choice in chain.roles(names) else names[0]
            keep = (proposal or {}).get("keep")
            if keep in names and latency[keep] is not None:
                wanted = keep
            instant = bool(manual and manual != self.manual and latency[wanted] is not None)
            if limits["network_interval"]:
                limits["network_interval"] = source.get("owner_interval", 0)
            policy.choose(latency, now, 0 if instant else limits["recover"], wanted,
                          limit=0 if manual or keep else config.latency_limit(cfg),
                          loss=0 if manual or keep else config.loss_limit(cfg), quality=source["quality"],
                          network=None if manual or keep else limits,
                          min_dwell=0 if instant else limits["min_dwell"])
            if instant:
                policy.reason = "manual" if manual.get("until_failure") else "temporary"
            self.sample, self.manual = key, manual
        if self.path.stat().st_mtime_ns != version:
            return True
        if key[0] is not None and (self.base / "config.json").stat().st_mtime_ns != key[0]:
            policy.active = None
            source["confirmed_outage"] = False
            latency = source["latency"] = dict.fromkeys(names)
        effective = dict(cfg, _shared_vision=source["shared_vision"])
        with netfilter.snapshots():
            lease = wan_error = None
            if not proposal and policy.active is None and source.get("confirmed_outage") and not netfilter.installing(self.base):
                try:
                    lease = wan.activate(cfg, self.slot, names, self.base, version,
                                         owner_generation=key[0], runtime=self.runtime)
                except (ValueError, RuntimeError, OSError, TypeError, RecursionError):
                    self.cleanup_wan = True
                    wan_error = True
            if lease:
                active, ok, problem = None, True, None
                policy.reason = "emergency"
                self.cleanup_wan = True
            else:
                usable = (not proposal and latency.get(policy.active) is not None and not netfilter.installing(self.base))
                effective = self.native.prepare(effective, version, usable, owner_generation=key[0])
                active, ok, problem = monitor.apply_route(effective, policy, latency, active6=self.six.previous(cfg))
                if self.cleanup_wan:
                    if ok:
                        wan.cleanup(cfg)
                        self.cleanup_wan = False
                    else:
                        wan.revoke(cfg)
                problem = problem or wan_error
            six = self.six.reconcile(effective, active if ok else None, source["pids"].get(active), pool)
            exception = self.native.finish(effective, version, active if ok else None, names, six.get("active"))
            guard = pbr.kill_switch(effective, pbr.WAN if lease else active, names, active6=six.get("active")) if ok else None
        if (manual and manual.get("until_failure") and
                (not ok or chain.role_for(names, active) != manual["role"])):
            priority.withdraw(self.worker, manual)
            manual = self.manual = None
        if active != self.previous or self.was_wan != bool(lease):
            if self.previous:
                monitor.forget_ipv4(self.addresses[self.previous], cfg, shared=True)
            why = policy.reason or "routing"
            entry = events.switch_entry(names, "WAN" if self.was_wan else self.previous,
                                        "WAN" if lease else active, why, source["quality"])
            self.history = (self.history + [entry])[-50:]
            target = "wan" if lease else chain.role_for(names, active) or "blocked"
            events.record("monitor", "switch." + target + "." + why, bool(active or lease), self.slot, self.base)
            self.previous, self.was_wan = active, bool(lease)
        config.save(self.worker / "state.json", dict(source, active=active, pbr_ok=ok, ipv6=six,
                    generation=generation, stamp=time.monotonic(), kill_switch=guard, wan_until=lease, history=self.history,
                    temporary_priority=manual, shared=True, shared_order=list(cfg["shared"]), route_error=bool(problem),
                    native_error=self.native.error, **exception))
        return True

    def close(self):
        try:
            if self.cfg:
                try:
                    pbr.reconcile(self.cfg, None, self.physical)
                finally:
                    self.native.close(self.cfg)
                    try:
                        if self.cleanup_wan:
                            wan.cleanup(self.cfg)
                    finally:
                        self.six.close(self.cfg)
        finally:
            (self.worker / "state.json").unlink(missing_ok=True)


def run(slot, stop, base, runtime):
    session = Session(slot, base, runtime)
    with ThreadPoolExecutor(max_workers=1) as pool:
        try:
            while not stop.is_set():
                start = time.monotonic()
                try:
                    if not session.step(pool, start):
                        break
                except (OSError, RuntimeError, ValueError, KeyError, TypeError, RecursionError) as exc:
                    print("Общие каналы PBR:", type(exc).__name__, flush=True)
                    if session.cfg:
                        session.close()
                    session = Session(slot, base, runtime)
                stop.wait(max(.25, 5 - (time.monotonic() - start)))
        finally:
            session.close()
