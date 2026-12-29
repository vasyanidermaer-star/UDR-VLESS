"""Network-agent side of the connection catalog. Web requests never start a client."""

import collections
import dataclasses
import hashlib
import json
import threading
import time

from . import config, core, events
from . import connection_engine as engine
from . import connections as db

FAILURES = 3
RECOVERY = 120


@dataclasses.dataclass
class Sample:
    failures: int = 0
    success_since: float = None
    last: float = None
    ms: int = None
    history: collections.deque = dataclasses.field(default_factory=lambda: collections.deque(maxlen=16))

    def observe(self, ok, ms, now, interval):
        if self.last is None or now - self.last > max(75, interval * 2.5):
            self.failures = 0
            self.success_since = None
        self.last = now
        self.history.append(bool(ok))
        if ok:
            self.failures = 0
            if self.success_since is None:
                self.success_since = now
            self.ms = int(ms) if type(ms) is int and ms > 0 else None
        else:
            self.failures += 1
            self.success_since = None
            self.ms = None

    def valid(self, now, interval):
        return self.success_since is not None and 0 <= now - self.last <= max(75, interval * 2.5)

    def loss(self):
        return 1 - sum(self.history) / len(self.history) if self.history else 1


class Selection:
    """Only entries from this group may compete. A stale standby never wins."""

    def __init__(self, group):
        self.group = group
        self.selected = group["selected"]
        self.slots = {i: Sample() for i in group["order"]}
        self.changed = None

    def record(self, key, ok, ms, now):
        self.slots[key].observe(ok, ms, now, self.group["interval"])

    def choose(self, now):
        mode = self.group["strategy"]
        if mode == "manual":
            return self.selected, "manual"
        current = self.slots[self.selected]
        order = self.group["order"]
        good = [key for key in order if self.slots[key].valid(now, self.group["interval"])]
        if not good:
            return self.selected, "blocked" if current.failures >= FAILURES else "hold"
        if mode == "latency":
            good.sort(key=lambda i: self.slots[i].ms or 10**9)
        elif mode == "stable":
            good.sort(key=lambda i: (self.slots[i].loss(), self.slots[i].ms or 10**9))
        best = good[0]
        if best == self.selected:
            return self.selected, "hold"
        if current.failures >= FAILURES:
            reason = "three_failures"
        else:
            candidate = self.slots[best]
            if (
                not current.valid(now, self.group["interval"])
                or now - candidate.success_since < RECOVERY
                or self.changed is not None
                and now - self.changed < RECOVERY
            ):
                return self.selected, "hold"
            if mode == "latency" and (
                not current.ms or not candidate.ms or current.ms - candidate.ms < max(25, current.ms * 0.20)
            ):
                return self.selected, "hold"
            if mode == "stable" and current.loss() - candidate.loss() < 0.12:
                return self.selected, "hold"
            reason = "recovered" if mode == "priority" else mode
        self.changed = now
        self.selected = best
        return best, reason


def _fingerprint(group, wan, items):
    use = group["order"] if group["strategy"] != "manual" else [group["selected"]]
    policy = {k: v for k, v in group.items() if k not in ("title", "country", "expected", "nexus_verified")}
    return hashlib.sha256(
        json.dumps([policy, wan, [engine.adapters.identity(items[k]).hex() for k in use]], sort_keys=True).encode()
    ).digest()


def _probe(record):
    if not record or type(record.get("ok")) is not bool:
        return None
    return {k: record[k] for k in ("ok", "time", "ms", "exit", "stages") if k in record}


class Active:
    def __init__(self, base, runtime, group, items, wan, log, worker=engine.Worker):
        self.base, self.runtime, self.group, self.items, self.wan = base, runtime, group, items, wan
        self.worker, self.log = worker, log
        self.selector = Selection(group)
        self.token = _fingerprint(group, wan, items)
        self.current = self.extra = None
        self.standbys = {}
        self.seen = {}
        self.last_stamp = None
        self.retry = 0
        self.error = None
        self.blocked = False
        self.last_rate = None
        self.speed = None
        self.check_time = -10

    def event(self, reason):
        self.log.append(
            dict(time=int(time.time()), group=self.group["id"], selected=self.selector.selected, reason=reason)
        )

    def _record(self, uid, data, now):
        sample = _probe(data)
        if sample:
            self.seen[uid] = sample
            self.selector.record(uid, sample["ok"], sample.get("ms"), now)

    def _failed(self, uid, now):
        self._record(uid, dict(ok=False, time=int(time.time()), stages={"worker": "failed"}), now)

    def _stop(self):
        if self.current:
            self.current.close()
            self.current = None
        self.speed = self.last_rate = self.last_stamp = None

    def close(self):
        self._stop()
        if self.extra:
            self.extra.close()
            self.extra = None

    def _launch(self, now):
        uid = self.selector.selected
        try:
            self.current = self.worker(self.base, self.runtime, self.items[uid], self.group, self.wan)
            self.error = None
            self.event("started")
            if (self.group["tun"] or self.items[uid]["type"] == "nexus") and not self.group["interval"]:
                self.current.probe(False)
        except (ValueError, OSError, RuntimeError, KeyError):
            self.error = "engine"
            self._failed(uid, now)
            self.retry = now + max(15, self.group["interval"])
            self.event("engine_failed")

    def _alternatives(self, now):
        if self.group["strategy"] == "manual":
            return
        if self.extra:
            if not self.extra.ready.is_set() and now - self.extra.started < 20:
                return
            uid = self.extra.id
            if "ok" in self.extra.status:
                self._record(uid, self.extra.status, now)
            else:
                self._failed(uid, now)
            self.extra.close()
            self.extra = None
        # A slow handshake must not keep the later standbys out of rotation.
        for uid in sorted(self.group["order"], key=lambda key: self.standbys.get(key, 0)):
            if (
                uid == self.selector.selected
                and not self.blocked
                or now < self.standbys.get(uid, 0)
                or self.items[uid]["type"] == "direct"
                or self.items[uid]["type"] == "nexus"
                and not (self.group.get("nexus_auto") is True and self.group.get("nexus_verified") == uid)
            ):
                continue
            self.standbys[uid] = now + self.group["interval"]
            try:
                self.extra = self.worker(
                    self.base, self.runtime, self.items[uid], self.group, self.wan, standby=True
                )
            except (ValueError, OSError, RuntimeError):
                self._failed(uid, now)
            break

    def tick(self, now, command=None):
        if self.current and (not self.current.alive or time.time() - self.current.status.get("time", 0) > 30):
            self._stop()
            self._failed(self.selector.selected, now)
            self.error = "engine"
            self.event("stopped")
            self.retry = now + max(self.group["interval"], 15)
        if self.current and self.items[self.current.id]["type"] == "nexus":
            try:
                engine._nexus_device(self.items[self.current.id], self.base, self.runtime)
            except (ValueError, OSError):
                self._stop()
                self.error = "nexus"
                self.retry = now + 15
        if not self.current and not self.blocked and now >= self.retry:
            self._launch(now)
        if self.current:
            if command is not None and now - self.check_time >= 10:
                self.current.probe(command["full"])
                self.check_time = now
            state = self.current.status
            sample = state.get("probe") or {}
            if sample and sample.get("time") != self.last_stamp:
                self._record(self.current.id, sample, now)
                self.last_stamp = sample.get("time")
            if self.last_rate and self.last_rate[0] < state["time"]:
                ts, rx, tx = self.last_rate
                sec = state["time"] - ts
                self.speed = dict(rx=max(0, (state["rx"] - rx) // sec), tx=max(0, (state["tx"] - tx) // sec))
            self.last_rate = (state["time"], state["rx"], state["tx"])
        self._alternatives(now)
        before = self.selector.selected
        chosen, reason = self.selector.choose(now)
        if reason == "blocked" and not self.blocked:
            # Withdraw listeners, including the TUN bridge. Recovery probes
            # run without listeners so there is no route to a failed exit.
            self._stop()
            self.blocked = True
            self.event("unavailable")
        elif chosen != before or self.blocked and self.selector.slots[chosen].valid(now, self.group["interval"]):
            self.close()
            self.blocked = False
            self.retry = 0
            self.event(reason if chosen != before else "reachable")
            self._launch(now)
        state = self.current.status if self.current else {}
        out = {
            k: state[k]
            for k in (
                "started",
                "time",
                "rx",
                "tx",
                "requests",
                "accepted",
                "connections",
                "udp",
                "failed",
                "checking",
                "peers",
            )
            if k in state
        }
        out.update(
            running=bool(self.current and self.current.alive),
            active=chosen,
            error="unavailable" if self.blocked else self.error,
            probe=self.seen.get(chosen, {}),
            samples=dict(self.seen),
            speed=self.speed,
            wan=self.wan,
            failures=self.selector.slots[chosen].failures,
        )
        return out


class Controller:
    def __init__(self, base, runtime):
        self.base, self.runtime = base, runtime
        self.states = {}
        self.log = collections.deque(maxlen=64)
        self.last_cmd = None
        self.last_net = None
        self.idle_at = None
        self.net = {}
        self.rev = None
        self.catalog = None
        self.last_file = None

    def close_group(self, key):
        row = self.states.pop(key)
        row.close()
        row.event("disabled")

    def close(self):
        for key in list(self.states):
            self.close_group(key)

    def step(self, now):
        path = self.base / db.FILE
        if not path.exists():
            if self.states:
                self.close()
            if self.catalog is not None:
                (self.runtime / db.LIVE).unlink(missing_ok=True)
                self.catalog = self.last_file = self.rev = self.last_net = self.idle_at = None
            return
        info = path.stat()
        stamp = info.st_ino, info.st_mtime_ns
        if stamp != self.last_file:
            self.catalog = db.get(self.base)
            self.last_file = stamp
        catalog = self.catalog
        rev = catalog["rev"]
        if db.expired(catalog.get("trial")):
            db.watchdog(self.base)
            return
        if not any(group["enabled"] for group in catalog["groups"].values()):
            self.close()
            if self.idle_at is None or rev != self.rev or now - self.idle_at >= 10:
                config.save(
                    self.runtime / db.LIVE,
                    dict(stamp=time.monotonic(), rev=rev, groups={}, events=list(self.log)),
                )
                self.idle_at, self.rev, self.last_net = now, rev, None
            return
        self.idle_at = None
        if self.last_net is None or now - self.last_net >= 20 or rev != self.rev:
            self.net = db.inventory(self.base)
            self.rev, self.last_net = rev, now
        items = db.records(catalog)
        wanted = {}
        report = {}
        for key, group in catalog["groups"].items():
            if not group["enabled"]:
                continue
            wan = self.net["wan"] if group["wan"] == "auto" else group["wan"]
            if wan not in self.net["wans"] or not all(
                any(p["device"] == lan["device"] and p["host"] == lan["host"] for lan in self.net["lans"])
                for p in group["ports"]
            ):
                report[key] = dict(running=False, error="network")
                continue
            wanted[key] = (group, wan)
        # Close old processes first, including rollback and WAN reassignment.
        for key, row in list(self.states.items()):
            if key not in wanted or _fingerprint(*wanted[key], items) != row.token:
                self.close_group(key)
        req = config.read_settings(db.command_path(self.runtime), limit=2048, default={}, error=db.BAD)
        if not (
            req.get("rev") == rev
            and req.get("created") != self.last_cmd
            and config.request_current(req.get("created"), now, 30)
        ):
            req = {}
        else:
            self.last_cmd = req["created"]
        for key, (group, wan) in wanted.items():
            try:
                if key not in self.states:
                    self.states[key] = Active(self.base, self.runtime, group, items, wan, self.log)
                report[key] = self.states[key].tick(now, req if req.get("group") == key else None)
            except (OSError, ValueError, TypeError, KeyError, RuntimeError):
                if key in self.states:
                    self.close_group(key)
                report[key] = dict(running=False, error="engine")
        config.save(
            self.runtime / db.LIVE, dict(stamp=time.monotonic(), rev=rev, groups=report, events=list(self.log))
        )


_last_watchdog = None


def rollback_available():
    return _last_watchdog is not None and 0 <= time.monotonic() - _last_watchdog < 5


def _watchdog(stop, base):
    global _last_watchdog
    # Independent of the HTTPS process and blocking startup/DNS in the supervisor.
    from . import tunnel_switch

    last = None
    deadline = None
    while not stop.is_set():
        try:
            if tunnel_switch.watchdog(base):
                events.record("monitor", "tunnels.rollback", True, directory=base)
            _last_watchdog = time.monotonic()
            if (base / db.FILE).exists():
                info = (base / db.FILE).stat()
                stamp = info.st_ino, info.st_mtime_ns
                if stamp != last or deadline is not None and time.monotonic() >= deadline:
                    plan = db.get(base).get("trial")
                    if db.expired(plan):
                        if db.watchdog(base):
                            events.record("monitor", "connections.rollback", True, directory=base)
                        continue
                    deadline = plan["created"] + db.TIMEOUT if plan else None
                    last = stamp
            if (base / db.DRAFT).exists():
                with core._lock(base / db.LOCK):
                    draft = config.read_settings(base / db.DRAFT, limit=db.MAX_DB, default=None, error=db.BAD)
                    if draft and (
                        draft.get("boot") != db.boot()
                        or not config.request_current(draft.get("created"), time.monotonic(), 900)
                    ):
                        (base / db.DRAFT).unlink(missing_ok=True)
        except (OSError, ValueError, TypeError, KeyError, RuntimeError, core.LockBusy):
            pass
        stop.wait(0.5)
    _last_watchdog = None


def run(stop, base, runtime):
    watchdog = threading.Thread(target=_watchdog, args=(stop, base), daemon=True, name="connection-rollback")
    watchdog.start()
    manager = Controller(base, runtime)
    try:
        while not stop.is_set():
            try:
                manager.step(time.monotonic())
            except Exception:
                manager.close()
                events.record("monitor", "connections.engine", False, directory=base)
                stop.wait(4)
            stop.wait(1)
    finally:
        manager.close()
        watchdog.join(timeout=1)
