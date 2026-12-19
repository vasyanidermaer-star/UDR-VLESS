"""Opt-in IPv4 forwarding counters. Store daily MAC totals, never remote addresses."""
import fcntl
import ipaddress
import re
import secrets
import subprocess
import time

from . import chain, config, pbr, profiles, routecheck, routeconfig, routing

SETTINGS = "client-accounting.json"
TOTALS = "client-traffic.json"
CURRENT = "traffic-state.json"
PERIODS = (1, 7, 30)
DAY = 86400
INTERVAL = 30


def settings(base=config.BASE):
    value = config.read(base / SETTINGS, {})
    if not value:
        return None
    if (not isinstance(value, dict) or set(value) != {"enabled", "key"}
            or type(value["enabled"]) is not bool or not isinstance(value["key"], str)
            or not re.fullmatch(r"[a-f0-9]{12}", value["key"])):
        raise ValueError("Повреждены настройки учёта трафика.")
    return value


def configure(enabled, base=config.BASE):
    if type(enabled) is not bool:
        raise ValueError("Выберите режим учёта.")
    with (base / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        before = settings(base)
        if bool(before and before["enabled"]) == enabled:
            return
        key = before["key"] if before else secrets.token_hex(6)
        config.save(base / SETTINGS, {"key": key, "enabled": enabled})


def summarize(data, days, today):
    if type(days) is not int or days not in PERIODS:
        raise ValueError("Выберите 1, 7 или 30 дней.")
    clients = {}
    for day in range(today - days + 1, today + 1):
        for mac, counters in data.get(str(day), {}).items():
            if not routeconfig.MAC.fullmatch(mac) or not isinstance(counters, dict):
                continue
            row = clients.setdefault(mac, {"mac": mac, "rx": 0, "tx": 0})
            for key in ("rx", "tx"):
                value = counters.get(key)
                if type(value) is int and 0 <= value < 2**64:
                    row[key] += value
    return sorted(clients.values(), key=lambda row: -(row["rx"] + row["tx"]))


def report(days=7, base=config.BASE, runtime=config.RUN):
    cfg = settings(base)
    status = config.read(runtime / CURRENT, {})
    enabled = bool(cfg and cfg["enabled"])
    fresh = bool(enabled and status.get("key") == cfg["key"]
                 and 0 <= time.monotonic() - status.get("stamp", -1e9) <= 90)
    data = status["totals"] if fresh else config.read(base / TOTALS, {})
    rows = summarize(data, days, int(time.time()) // DAY)
    from . import clients
    names = clients.labels(base)
    for row in rows:
        if row["mac"] in names:
            row["name"] = names[row["mac"]]
    return {"days": days, "enabled": enabled, "running": fresh and not status.get("error"),
            "clients": rows, "rx": sum(r["rx"] for r in rows), "tx": sum(r["tx"] for r in rows)}


def _layout(key):
    if not re.fullmatch(r"[a-f0-9]{12}", key):
        raise ValueError("Некорректный идентификатор счётчиков.")
    hook = "UVT" + key
    table = ("iptables", "mangle", "FORWARD", hook, (hook,))
    return table, {"rx": hook + "_rx", "tx": hook + "_tx"}


def _snapshot(name):
    counts = {}
    for line in pbr._run("ipset", "save", name).splitlines():
        fields = line.split()
        if fields[:2] != ["add", name]:
            continue
        if "bytes" not in fields:
            raise RuntimeError("В ядре недоступны счётчики ipset.")
        counts[str(ipaddress.IPv4Address(fields[2]))] = int(fields[fields.index("bytes") + 1])
    return counts


def _batch(lines):
    if lines:
        result = subprocess.run(["ipset", "restore", "-exist"], input="\n".join(lines) + "\n",
                                text=True, timeout=8, capture_output=True)
        if result.returncode:
            raise RuntimeError("Не удалось обновить список счётчиков.")


def cleanup(key):
    table, sets = _layout(key)
    routing.Chains().sync(table)
    current = routing.set_names()
    for name in sets.values():
        if name in current:
            pbr._run("ipset", "destroy", name)


def accumulate(totals, previous, peers, counts, today):
    """Treat counter resets, IP reassignment and missing neighbors as new baselines."""
    earliest = today - 29
    for date in list(totals):
        if not (date.isdecimal() and earliest <= int(date) <= today):
            del totals[date]
    baseline = {}
    for ip, mac in peers.items():
        values = {direction: seen.get(ip, 0) for direction, seen in counts.items()}
        baseline[ip] = (mac, values)
        before = previous.get(ip)
        if not before or before[0] != mac:
            continue
        for direction, value in values.items():
            change = value - before[1].get(direction, 0)
            if change <= 0:
                continue
            usage = totals.setdefault(str(today), {})
            if len(usage) >= 1024 and mac not in usage:
                continue
            row = usage.setdefault(mac, {"rx": 0, "tx": 0})
            row[direction] += change
    return baseline


class Collector:
    def __init__(self, base=config.BASE, runtime=config.RUN):
        self.base, self.runtime = base, runtime
        self.totals = config.read(base / TOTALS, {})
        self.chains = routing.Chains()
        self.previous = {}
        self.last_day = None
        self.key = None
        self.saved = time.monotonic()

    def checkpoint(self):
        if self.totals != config.read(self.base / TOTALS, {}):
            config.save(self.base / TOTALS, self.totals)
        self.saved = time.monotonic()

    def close(self):
        if self.key:
            try:
                self.checkpoint()
            finally:
                cleanup(self.key)
            self.key = None
            self.previous = {}
            (self.runtime / CURRENT).unlink(missing_ok=True)

    def poll(self):
        today = int(time.time()) // DAY
        if self.last_day != today and self.totals:
            accumulate(self.totals, {}, {}, {}, today)
            self.checkpoint()
        self.last_day = today
        cfg = settings(self.base)
        key = cfg["key"] if cfg and cfg["enabled"] else None
        if key != self.key:
            self.close()
            self.key = key
        if not key:
            return
        table, sets = _layout(key)
        for name in sets.values():
            pbr._run("ipset", "create", name, "hash:ip", "family", "inet", "maxelem", "1024", "counters", "-exist")
        peers = {}
        for row in routecheck.devices():
            address = str(ipaddress.IPv4Address(row["ip"]))
            if address in peers and peers[address] != row["mac"]:
                peers[address] = None
            else:
                peers[address] = row["mac"]
        peers = {ip: mac for ip, mac in peers.items() if mac}
        counts = {direction: _snapshot(name) for direction, name in sets.items()}
        batch = []
        for direction, name in sets.items():
            batch.extend(f"del {name} {ip}" for ip in counts[direction].keys() - peers.keys())
            batch.extend(f"add {name} {ip}" for ip in peers.keys() - counts[direction].keys())
        _batch(batch)
        tunnels = list(chain.names("primary", config.read(self.base / "config.json", {})))
        for slot, profile in profiles.read_registry(self.base).items():
            if profile.get("enabled") and "shared" not in profile:
                tunnels.extend(chain.names(slot, profile))
        rules = []
        for name in tunnels:
            rules += [f"-o {name} -m set --match-set {sets['tx']} src -j RETURN",
                      f"-i {name} -m set --match-set {sets['rx']} dst -j RETURN"]
        self.chains.sync(table, {table[3]: rules})
        self.previous = accumulate(self.totals, self.previous, peers, counts, today)
        config.save(self.runtime / CURRENT, dict(key=key, totals=self.totals, stamp=time.monotonic()))
        if time.monotonic() - self.saved >= 600:
            self.checkpoint()


def run(stop, base=config.BASE, runtime=config.RUN):
    collector = Collector(base, runtime)
    warned = False
    try:
        while not stop.is_set():
            try:
                collector.poll()
                warned = False
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, KeyError, IndexError):
                if not warned:
                    print("Учёт трафика временно недоступен. Проверьте ipset и контроллер.", flush=True)
                warned = True
            stop.wait(INTERVAL)
    finally:
        try:
            collector.close()
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            print("Не удалось завершить учёт трафика.", flush=True)
