"""Bounded RAM-only operational telemetry, no addresses or connection logs."""
import os
import shutil
import time
from pathlib import Path
from . import xray_worker
from .config import NAMES


def cpu_total():
    fields = [int(x) for x in Path("/proc/stat").read_text().splitlines()[0].split()[1:9]]
    return sum(fields), fields[3] + fields[4]


def memory():
    values = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key, value = line.split(":", 1)
        if key in ("MemTotal", "MemAvailable"):
            values[key] = int(value.split()[0]) * 1024
    return {"total": values["MemTotal"], "used": values["MemTotal"] - values["MemAvailable"]}


def disk(path="/data"):
    values = shutil.disk_usage(path)
    return {"total": values.total, "used": values.used, "free": values.free}


def temperature(root=Path("/sys/class")):
    sensors = list((root / "thermal").glob("thermal_zone*/temp"))
    if not sensors:
        sensors = list((root / "hwmon").glob("hwmon*/temp*_input"))
    current = []
    for path in sensors[:64]:
        try:
            value = int(path.read_text().strip()) / 1000
            if -20 <= value <= 140:
                current.append(value)
        except (ValueError, OSError):
            pass
    return round(max(current), 1) if current else None


def uptime(path=Path("/proc/uptime")):
    return int(float(path.read_text().split()[0]))


def interface(name):
    root = Path("/sys/class/net") / name
    stats = root / "statistics"
    return (int((root / "ifindex").read_text()), int((stats / "rx_bytes").read_text()),
            int((stats / "tx_bytes").read_text()))


def process(pid):
    fields = (Path("/proc") / str(pid) / "stat").read_text().rsplit(")", 1)[1].split()
    return (pid, fields[19]), (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK"), int(fields[21]) * os.sysconf("SC_PAGE_SIZE")


def safe(fn, *args):
    try:
        return fn(*args)
    except (OSError, ValueError, IndexError, KeyError, OverflowError):
        return None


class Sampler:
    def __init__(self, names=NAMES):
        self.names = tuple(names)
        self.last = None
        self.series = []
        self.host = {}
        self.sampled = None

    def counter_ids(self):
        """For the private collector only. An interface name and PID may both be reused."""
        if not self.last:
            return {}
        _, _, nets, procs = self.last
        return {name: [nets[name][0], *procs[name][0]] for name in self.names if nets[name] and procs[name]}

    def sample(self, pids):
        now = time.monotonic()
        host = safe(cpu_total)
        nets = {n: safe(interface, n) for n in self.names}
        procs = {n: safe(process, pids[n]) if n in pids else None for n in self.names}
        output = {"time": int(time.time()), "cpu": None, "memory": safe(memory), "channels": {}}
        if self.sampled is None or now - self.sampled >= 30:
            self.host = {"disk": safe(disk), "temperature_c": safe(temperature)}
            self.sampled = now
        output.update(self.host, uptime_seconds=safe(uptime))
        old = self.last
        elapsed = now - old[0] if old else 0
        if old and host and old[1] and host[0] > old[1][0]:
            total, idle = host[0] - old[1][0], host[1] - old[1][1]
            output["cpu"] = round(100 * max(0, min(1, (total - idle) / total)), 1)
        for n in self.names:
            net, proc = nets[n], procs[n]
            row = dict(rx_bps=None, tx_bps=None, rx_bytes=None, tx_bytes=None, cpu=None, rss=None)
            if net:
                row.update(rx_bytes=net[1], tx_bytes=net[2])
                before = old[2].get(n) if old else None
                if before and elapsed > 0 and net[0] == before[0] and net[1] >= before[1] and net[2] >= before[2]:
                    row.update(rx_bps=round(8 * (net[1] - before[1]) / elapsed),
                               tx_bps=round(8 * (net[2] - before[2]) / elapsed))
            if proc:
                row["rss"] = proc[2]
                row.update(safe(xray_worker.usage, n, pids[n]) or {})
                before = old[3].get(n) if old else None
                if before and elapsed > 0 and proc[0] == before[0] and proc[1] >= before[1]:
                    row["cpu"] = round(100 * (proc[1] - before[1]) / elapsed, 1)
            output["channels"][n] = row
        self.last = (now, host, nets, procs)
        self.series.append({"time": output["time"], "channels": {n: {k: output["channels"][n][k]
                            for k in ("rx_bps", "tx_bps")} for n in self.names}})
        self.series = self.series[-120:]
        return dict(output, series=self.series[:])
