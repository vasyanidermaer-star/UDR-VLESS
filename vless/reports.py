"""Minute observations aggregated by UTC hour. No endpoints, domains or client IDs."""
import csv
import fcntl
import io
import math
import os
from pathlib import Path
import re
import statistics
import subprocess
import time

from . import chain, channel_history, config, lanoffload, metrics, profiles, telemetry

FILE = "router-observations.json"
FOLDER = "router-reports"
DAY = 86400
PERIODS = (1, 7, 30)
HOST_FIELDS = ("cpu_pct", "memory_pct", "disk_free_bytes", "temperature_c", "conntrack_pct")
KINDS = (*chain.ROLES, "wan", "blocked", "unknown")
KNOWN = ("xray", "python3", "unifi-core", "dnsmasq", "java", "mongod", "postgres", "node",
         "suricata", "systemd", "ubios-udapi-ser", "redis-server", "nginx", "systemd-journal")


def _number(value):
    return type(value) in (float, int) and 0 <= value < 2**64 and math.isfinite(value)


def ratio(count, total):
    if _number(count) and _number(total) and total > 0:
        return round(100 * count / total, 2)
    return None


def _integer(path):
    return int(Path(path).read_text().strip())


def conntrack():
    root = Path("/proc/sys/net/netfilter")
    count = telemetry.safe(_integer, root / "nf_conntrack_count")
    limit = telemetry.safe(_integer, root / "nf_conntrack_max")
    return {"count": count, "max": limit, "pct": ratio(count, limit)}


def processes(root=Path("/proc")):
    """Only predefined component names and aggregate RSS. No process arguments."""
    output = {}
    for folder in list(root.glob("[0-9]*"))[:4096]:
        try:
            name = (folder / "comm").read_text().strip()
            if name not in KNOWN:
                continue
            rss = int((folder / "statm").read_text().split()[1]) * os.sysconf("SC_PAGE_SIZE")
        except (OSError, ValueError, IndexError):
            continue
        if not _number(rss) or not rss:
            continue
        row = output.setdefault(name, {"name": name, "count": 0, "rss_bytes": 0})
        row["count"] += 1
        row["rss_bytes"] += rss
    return sorted(output.values(), key=lambda row: -row["rss_bytes"])[:12]


def _command(argv, timeout=4):
    try:
        job = subprocess.run(argv, capture_output=True, timeout=timeout)
        if job.returncode == 1 and argv[0] == "journalctl" and not job.stderr and not job.stdout:
            return ""
        if job.returncode == 0:
            return job.stdout.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def checks(base):
    result = {}
    for name in ("udr-vless", "udr-vless-web"):
        if name == "udr-vless-web" and not (base / "web.json").exists():
            continue
        state = _command(["systemctl", "show", "-p", "ActiveState", "--value", name])
        result[name] = state.strip() == "active" if state else None
    clock = _command(["timedatectl", "show", "-p", "NTPSynchronized", "--value"])
    result["clock"] = {"yes": True, "no": False}.get((clock or "").strip())
    journal = _command(["journalctl", "--no-pager", "-k", "-b", "--since", "24 hours ago",
                        "-n", "200", "-o", "cat", "--case-sensitive=no", "--grep",
                        "out of memory:|oom-kill:|I/O error|EXT4-fs error|Buffer I/O"])
    for kind, pattern in (("oom", "out of memory:|oom-kill:"), ("io", "I/O error|EXT4-fs error|Buffer I/O")):
        result[kind] = (sum(bool(re.search(pattern, row, re.I)) for row in journal.splitlines())
                        if journal is not None else None)
    return result


def wired_lan_check(runtime, *, live=False):
    """Use eligibility from the running service, including its systemd environment."""
    state = _read(runtime / FILE)
    stamp = state.get("time")
    checks = state.get("checks")
    if (type(stamp) is not int or not 0 <= time.time() - stamp <= 150
            or not isinstance(checks, dict) or "lan_tso" not in checks):
        return {}
    value = checks["lan_tso"]
    if live and type(value) is bool:
        return lanoffload.observation()
    return {"lan_tso": value if type(value) is bool else None}


def vpn_check(base, runtime):
    """Check selected client routes from the current worker, without retaining any address."""
    try:
        cfg, state = metrics.primary_state(base, runtime)
        policy = cfg.get("routing") or {}
        vpn = [r for r in policy.get("assignments", ()) if r["kind"] == "vpn"]
        if not policy.get("extra_subnets") and not vpn:
            return {}
        routing = state.get("routing") or {}
        if routing.get("error"):
            return {"vpn_subnets": False}
        if vpn:
            from . import route_sets
            states = {row["set"]: row["state"] for row in (routing.get("exits") or {}).get("rows", ())}
            if any(states.get(route_sets.name(row)) != "ready" for row in vpn):
                return {"vpn_subnets": False}
        missing = routing.get("missing")
        if isinstance(missing, list) and isinstance(routing.get("ready"), bool):
            return {"vpn_subnets": routing["ready"] and not missing}
    except (OSError, ValueError, TypeError, RecursionError, AttributeError):
        pass
    return {"vpn_subnets": None}


def warnings(latest, system, fill_days=None):
    """Stable warning codes, shared between dashboard and notification backends."""
    alerts = []
    for key, threshold in (("cpu_pct", 90), ("memory_pct", 92), ("temperature_c", 85), ("conntrack_pct", 85)):
        if _number(latest.get(key)) and latest[key] >= threshold:
            alerts.append(key)
    remaining = latest.get("disk_free_bytes")
    if _number(remaining) and remaining < 512 * 2**20:
        alerts.append("space")
    elif _number(fill_days) and fill_days < 14:
        alerts.append("forecast")
    for key in ("udr-vless", "udr-vless-web", "clock", "vpn_subnets", "workers", "lan_tso"):
        if system.get(key) is False:
            alerts.append(key)
    for key in ("oom", "io"):
        if system.get(key):
            alerts.append(key)
    return alerts


def observe(base, runtime):
    sources = {}
    snapshot = metrics.snapshot(base, runtime, sources=sources)
    host = snapshot["host"]
    table = conntrack()
    values = {"cpu_pct": ratio(host.get("cpu_ratio"), 1),
              "memory_pct": ratio(host.get("memory_used_bytes"), host.get("memory_total_bytes")),
              "disk_free_bytes": host.get("disk_free_bytes"), "disk_total_bytes": host.get("disk_total_bytes"),
              "temperature_c": host.get("temperature_c"),
              "conntrack_pct": table["pct"]}
    records = {}
    for slot, profile in snapshot["profiles"].items():
        if not profile["enabled"]:
            continue
        entry, state = sources[slot]
        keys = channel_history.identities(slot, entry)
        active = ("wan" if profile.get("emergency_wan") else profile["active"]
                  or ("blocked" if profile["ready"] else "unknown"))
        endpoints = {}
        for role, row in profile["channels"].items():
            if role not in keys:
                # A shared profile adds routing time, never a second copy of owner bytes or probes.
                continue
            name = chain.device(slot, role, entry)
            source = state.get("quality", {}).get(name, {}).get("source")
            endpoints[role] = {"key": keys[role], "counters": state.get("probe_totals", {}).get(name),
                               "available": row["up"] if source in ("https", "rx", "backoff") else None,
                               "ms": row["latency_seconds"] * 1000 if row["up"] and not row.get("probe_rx") else None,
                               "rx": row["rx_bytes"], "tx": row["tx_bytes"],
                               "counter_id": state.get("counter_ids", {}).get(name),
                               "pid": state.get("pids", {}).get(name)}
        records[slot] = {"active": active, "channels": endpoints}
    return values, records, table


def _add(row, key, value):
    if not _number(value):
        return
    target = row.setdefault(key, [0, 0, value])
    target[0] += 1
    target[1] += value
    target[2] = max(target[2], value)


def _mean(row, key):
    group = row.get(key)
    return round(group[1] / group[0], 2) if group and group[0] else None


def _empty():
    return dict.fromkeys((*KINDS, "switches", "rx", "tx"), 0)


def accumulate(bucket, values, records, previous):
    bucket["samples"] = bucket.get("samples", 0) + 1
    for key in HOST_FIELDS:
        _add(bucket, key, values.get(key))
    rows = bucket.setdefault("profiles", {})
    for slot, item in records.items():
        row = rows.setdefault(slot, _empty())
        old = previous.get(slot, {})
        active = item["active"]
        row[active] = row.get(active, 0) + 1
        if old.get("active") in chain.ROLES and active in chain.ROLES and old["active"] != active:
            row["switches"] += 1
        for role, channel in item["channels"].items():
            _add(row, role + "_ms", channel["ms"])
            prior = old.get("channels", {}).get(role, {})
            delta = channel_history.bytes_delta(channel, prior)
            for key, value in delta.items():
                row[key] += value
            if channel.get("key"):
                channel_history.accumulate(bucket, slot, role, channel, prior, active, delta)


def path_for(base, day):
    return base / FOLDER / ("%02d.json" % (day % 31))


def _read(path):
    try:
        row = config.read(path, {})
    except (OSError, ValueError, RecursionError):
        return {}
    if isinstance(row, dict) and isinstance(row.get("hours"), dict):
        return row
    return {}


def _day(base, day):
    data = _read(path_for(base, day))
    if data.get("day") != day:
        return {"day": day, "hours": {}}
    return data


def persist(base, data):
    if data and data.get("hours"):
        (base / FOLDER).mkdir(mode=0o700, exist_ok=True)
        config.save(path_for(base, data["day"]), data)


def forecast(points):
    """Median daily decline, with at least three days of recorded free space."""
    if len(points) < 3:
        return None
    declines = [(a - b) / (j - i) for (i, a), (j, b) in zip(points, points[1:]) if j > i]
    rate = statistics.median(declines) if declines else 0
    return round(points[-1][1] / rate, 1) if rate >= 2**20 else None


def _disk_point(data, max_hour=23):
    for hour in range(max_hour, -1, -1):
        try:
            available = _mean(data["hours"].get(str(hour), {}), "disk_free_bytes")
        except (IndexError, ValueError, TypeError, KeyError, AttributeError, ArithmeticError):
            return []
        if _number(available):
            return [(data["day"], available)]
    return []


def _combine(hours):
    output = {}
    observed = 0
    for hour in hours:
        observed += hour.get("samples", 0)
        for slot, sample in hour.get("profiles", {}).items():
            if slot not in ("primary", *profiles.IDS):
                continue
            row = output.setdefault(slot, _empty())
            for key in (*KINDS, "switches", "rx", "tx"):
                row[key] += sample.get(key, 0)
            for role in chain.ROLES:
                key = role + "_ms"
                if key in sample:
                    group = row.setdefault(key, [0, 0])
                    group[0] += sample[key][0]
                    group[1] += sample[key][1]
    for row in output.values():
        running = sum(row[role] for role in chain.ROLES)
        row["up_pct"] = ratio(running, running + row["blocked"] + row["wan"])
        for role in chain.ROLES:
            key = role + "_ms"
            row[key] = _mean(row, key)
    return observed, output


def report(days=7, base=config.BASE, runtime=config.RUN, *, end_day=None, now=None, rolling=False):
    if type(days) is not int or days not in (range(1, 31) if rolling else PERIODS):
        if rolling:
            raise ValueError("Выберите от 1 до 30 дней.")
        raise ValueError("Выберите 1, 7 или 30 дней.")
    now = int(time.time()) if now is None else int(now)
    today = now // DAY
    last = today if end_day is None else end_day
    if type(last) is not int or not today - (7 if days == 7 else 1) <= last <= today:
        raise ValueError("Выберите текущие или последние завершённые сутки.")
    state = _read(runtime / FILE)
    hours, timeline, points = [], [], []
    last_hour = min(now // 3600, last * 24 + 23)
    first_hour = last_hour + 1 - days * 24 if rolling else (last - days + 1) * 24
    for day in range(min(last - 6, first_hour // 24), last + 1):
        data = state if day == state.get("day") else _day(base, day)
        for i in range(24):
            stamp = day * 24 + i
            if stamp > last_hour:
                continue
            bucket = data["hours"].get(str(i), {})
            if bucket and stamp >= first_hour:
                # Retain only the aggregate columns for 30-day reports.
                hours.append(dict(samples=bucket.get("samples", 0), profiles=bucket.get("profiles", {})))
            if stamp > last_hour - 24:
                point = {k: _mean(bucket, k) for k in HOST_FIELDS}
                point.update(hour=stamp * 3600, samples=bucket.get("samples", 0))
                timeline.append(point)
        if day >= last - 6:
            points.extend(_disk_point(data, min(23, last_hour - day * 24)))
    observed, totals = _combine(hours)
    estimate = forecast(points)
    fresh = state.get("day") == today and 0 <= now - state.get("time", 0) <= 150
    current = state.get("values", {}) if fresh else {}
    checks_now = state.get("checks", {}) if fresh else {}
    result = {"days": days, "from": first_hour * 3600, "until": min(now, (last + 1) * DAY),
              "fresh": fresh, "samples": observed, "profiles": totals,
              "last_sample": state.get("time"), "host": current,
              "conntrack": state.get("conntrack") if fresh else None,
              "hours": timeline, "checks": checks_now, "disk_days_left": estimate,
              "warnings": warnings(current, checks_now, estimate) if fresh else ["stale"]}
    result["speeds"] = speed_history(base, result["from"], result["until"])
    return result


def channels(base=config.BASE, runtime=config.RUN, *, now=None, days=1, primary_hours=False):
    """The last N x 24 UTC hours, including the current partial hour."""
    if type(days) is not int or not 1 <= days <= 30:
        raise ValueError("Выберите от 1 до 30 дней.")
    now = int(time.time()) if now is None else int(now)
    today = now // DAY
    current = _read(runtime / FILE)
    final = now // 3600
    first = final + 1 - 24 * days
    group = 1 if days == 1 or primary_hours else 24

    def timeline():
        for day in range(first // 24, today + 1):
            data = current if current.get("day") == day else _day(base, day)
            for hour in range(max(first, day * 24), min(final + 1, (day + 1) * 24)):
                yield data["hours"].get(str(hour % 24))

    entries = {"primary": config.read(base / "config.json", {}), **profiles.read_registry(base)}
    entries = {k: e for k, e in entries.items()
               if e.get("main") and (k == "primary" or k in profiles.IDS and e.get("enabled") is True)}
    if primary_hours:
        entries = {k:e for k,e in entries.items() if k=="primary"}
    series = channel_history.series(entries, timeline(), group)
    stamp = current.get("time")
    return dict(start=first * 3600, until=now, days=days, step_seconds=3600 * group, profiles=series,
                fresh=current.get("day") == today and type(stamp) is int and 0 <= now - stamp <= 150)


def channel_csv(data):
    """Only numeric fields and fixed identifiers, never editable labels or links."""
    output = io.StringIO(newline="")
    columns = ("minutes", "active_minutes", "up_pct", "probes", "failed", "deferred",
               "loss_pct", "ms", "rx", "tx", "traffic_minutes")
    writer = csv.writer(output)
    writer.writerow(("start_utc", "until_utc", "profile", "role", *columns))

    def utc(stamp):
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(stamp))

    for slot, profile in data["profiles"].items():
        for role, channel in profile["channels"].items():
            if slot not in chain.SLOTS or role not in chain.ROLES:
                continue
            for i, values in enumerate(channel["hours"]):
                start = data["start"] + i * data["step_seconds"]
                until = min(start + data["step_seconds"], data["until"])
                row = values or {}
                writer.writerow((utc(start), utc(until), slot, role,
                                 *(row[k] if _number(row.get(k)) else None for k in columns)))
    return output.getvalue()


def speed_history(base, start, end):
    try:
        values = config.read(base / "speed-history.json", [])
        if not isinstance(values, list):
            return []
    except (ValueError, OSError, RecursionError):
        return []
    out = []
    for row in values[-120:]:
        if (isinstance(row, dict) and row.get("role") in (*chain.ROLES, "wan")
                and row.get("profile") in ("primary", *profiles.IDS)
                and type(row.get("time")) is int and start <= row["time"] <= end
                and _number(row.get("download_mbps")) and type(row.get("streams")) is int
                and (row.get("upload_mbps") is None or _number(row["upload_mbps"]))):
            out.append({key: row.get(key) for key in
                        ("profile", "role", "time", "streams", "download_mbps", "upload_mbps")})
    return out


def record_speed(slot, role, result, base=config.BASE):
    try:
        now = int(time.time())
        sample = result["samples"][-1]
        if (not _number(sample["mbps"]) or type(sample["streams"]) is not int
                or role not in (*chain.ROLES, "wan") or slot not in ("primary", *profiles.IDS)):
            return
        with (base / ".speed.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            records = speed_history(base, now - 30 * DAY, now)
            records.append(dict(profile=slot, role=role, time=now, streams=sample["streams"],
                                download_mbps=sample["mbps"],
                                upload_mbps=result.get("upload_mbps") if _number(result.get("upload_mbps")) else None))
            config.save(base / "speed-history.json", records[-120:])
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        pass


class Collector:
    def __init__(self, base, runtime):
        self.base, self.runtime = base, runtime
        self.state = {}
        self.previous = {}
        self.check_time = -1e9
        self.system = {}
        self.last = -1e9
        self.unconfirmed = {}
        self.check_lan = False
        self.disk_points = []

    def _workers(self, records, mono):
        # Wait for three consecutive missing minutes. Gaps and recovery of a
        # different profile must not be counted against an enabled worker.
        prior = self.unconfirmed if 40 <= mono - self.last <= 90 else {}
        self.unconfirmed = {slot: min(3, prior.get(slot, 0) + 1) for slot, sample in records.items()
                            if sample["active"] == "unknown"}
        if not records:
            return {}
        if not self.unconfirmed:
            return {"workers": True}
        return {"workers": False if 3 in self.unconfirmed.values() else None}

    def tick(self):
        now, mono = int(time.time()), time.monotonic()
        day, hour = now // DAY, (now // 3600) % 24
        if self.state.get("day") != day:
            persist(self.base, self.state)
            self.state = _day(self.base, day)
            self.disk_points = [point for d in range(day - 6, day)
                                for point in _disk_point(_day(self.base, d))]
        if self.state.get("time", 0) // 60 == now // 60:
            return
        if self.state.get("time", 0) // 3600 != now // 3600:
            persist(self.base, self.state)
        values, records, table = observe(self.base, self.runtime)
        if mono - self.check_time >= 900:
            self.system = checks(self.base)
            if self.base == config.BASE and self.runtime == config.RUN:
                self.check_lan = lanoffload.eligible()
            self.check_time = mono
        bucket = self.state["hours"].setdefault(str(hour), {})
        accumulate(bucket, values, records, self.previous if 40 <= mono - self.last <= 90 else {})
        current = {**self.system, **vpn_check(self.base, self.runtime), **self._workers(records, mono)}
        if self.check_lan:
            current.update(lanoffload.observation())
        elif self.check_lan is None:
            current["lan_tso"] = None
        self.previous = records
        self.last = mono
        self.state.update(time=now, values=values, conntrack=table, checks=current)
        config.save(self.runtime / FILE, self.state)
        # Keep status requests independent of log reads, system commands and 31-day history.
        estimate = forecast(self.disk_points + _disk_point(self.state, hour))
        complete = (all(value is not None for value in current.values())
                    and all(_number(values.get(k)) for k in HOST_FIELDS if k != "temperature_c"))
        config.save(self.runtime / metrics.HEALTH_FILE, dict(stamp=mono, time=now, complete=complete,
                    warnings=len(warnings(values, current, estimate))))


def run(stop, directory, runtime):
    collector = Collector(directory, runtime)
    if stop.wait(10):
        return
    try:
        while not stop.is_set():
            try:
                collector.tick()
            except (OSError, ValueError, TypeError, RecursionError, AttributeError, KeyError, IndexError):
                # The telemetry path cannot interrupt tunnel checks.
                pass
            stop.wait(60 - (time.time() % 60) + .1)
    finally:
        try:
            persist(directory, collector.state)
        except (OSError, ValueError):
            pass
