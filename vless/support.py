"""Read-only panel diagnostics. No journal text, arbitrary commands or external delivery."""
from collections import Counter
import json
import re
import subprocess
import threading
import time

from . import chain, config, events, host_audit, metrics

# journalctl may append cursor, boot and sequence fields even when explicitly
# requesting a smaller set. Never pass any raw record on to the panel.
UNITS = {"udr-vless.service": "controller", "udr-vless-web.service": "web",
         "udr-vless-app-maintenance.service": "updates", "udr-vless-xray-maintenance.service": "core"}
MESSAGES = {
    "7d4958e842da4a758f6c1cdc7b36dcc5": "starting",
    "39f53479d3a045ac8e11786248231fbf": "started",
    "be02cf6855d2428ba40df7e9d022f03d": "failed",
    "de5b426a63be47a7b6ac3eaac82e2f6f": "stopping",
    "9d1aaa27d60140bd96365438aad20286": "stopped",
}
MAX_LOG = 120
LEVELS = ("ok", "error", "warning", "info")
SOURCES = (*events.ORIGINS, *UNITS.values())
# Legacy records only checked syntax. Never echo a user-supplied identifier
# (even if it happens to look like an operation) into a downloadable file.
ACTIONS = frozenset(name.replace("/", ".") for name in events.WEB) | frozenset("""
rollback swap rail cleanup web-off configure mtu dedup metrics-token switch auto priority
restart-channel passwd setup rebind web set dashboard.priority routing.router-pbr
chain.append chain.replace chain.up chain.down chain.remove ipv6.route ipv6.block
wan-fallback.on wan-fallback.off boot.enable boot.disable drift.repair
update.channel update.check update.verify update.apply update.rollback
xray.latest xray.check xray.update xray.rollback xray.pinned xray.recover
security.apply security.geo security.off security.block security.ensure
clients.accounting clients.label clients.set clients.controller.enable
clients.controller.refresh clients.controller.off backup.export backup.inspect backup.unpack
backup.restore backup.schedule.set backup.schedule.run backup.schedule.check backup.schedule.off
backup.telegram.enable backup.telegram.sync backup.telegram.off backup.remote.set backup.remote.key
backup.remote.sync backup.remote.off backup.remote.rotation backup.remote.restore
backup.local backup.telegram backup.sftp backup.integrity priority.released subscriptions.replaced subscriptions.refresh subscriptions.rejected
firmware.failed firmware.restored
sessions.revoke-all sessions.set users.totp users.totp-off vps.main vps.backup vps.key vps.register
vps.audit vps.rename vps.forget vps.rotate vps.update vps.recover
delivery.telegram delivery.ntfy delivery.webhook poll reboot.request reboot.failed
""".split())
REASONS = ("available", "unavailable", "routing", "manual", "temporary", "quality",
           "loss", "preferred", "emergency")
ACTIONS |= {"restart." + role for role in chain.ROLES} | {"drift.save", "profiles.label"}
ACTIONS |= {"service." + phase + "." + name for phase in ("request", "result")
            for name in ("dedup", "baseline", "repair", "udr-vless", "udr-vless-web")}
ACTIONS |= {"switch." + role + "." + reason for role in (*chain.ROLES, "blocked", "wan") for reason in REASONS}
VERSION = re.compile(r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(?:-rc\.[0-9]{1,4})?")
SYSTEM = ("private_state", "installation", "units", "service", "panel", "clock",
          "space", "oom", "io", "configuration", "backup")
ROUTE = ("route", "duplicates", "fresh")
CHANNEL = ("process", "owner", "tun", "mtu", "https")
_lock = threading.Lock()
_cache = {}


def _entry(raw, now):
    if not isinstance(raw, dict):
        return None
    stamp = raw.get("__REALTIME_TIMESTAMP")
    unit = raw.get("_SYSTEMD_UNIT")
    if unit == "init.scope" or unit is None:
        unit = raw.get("UNIT")
    priority = raw.get("PRIORITY")
    if (not isinstance(unit, str) or unit not in UNITS or not isinstance(stamp, str)
            or not re.fullmatch(r"[0-9]{1,17}", stamp) or not isinstance(priority, str)
            or not re.fullmatch(r"[0-7]", priority)):
        return None
    when = int(stamp) // 1_000_000
    if not now - 86400 <= when <= now:
        return None
    message = raw.get("MESSAGE_ID")
    code = MESSAGES.get(message, "entry") if isinstance(message, str) else "entry"
    level = ("error" if int(priority) <= 3 or code == "failed"
             else "warning" if priority == "4" else "info")
    return dict(time=when, origin=UNITS[unit], operation="systemd." + code, profile=None, level=level)


def journal():
    """Only metadata from four known units in the last day. Missing is distinct from empty."""
    args = ["journalctl", "--no-pager", "--since", "24 hours ago", "--output=json",
            "--output-fields=PRIORITY,_SYSTEMD_UNIT,UNIT,MESSAGE_ID", "-n", str(MAX_LOG)]
    for unit in UNITS:
        args.extend(("-u", unit))
    try:
        data = subprocess.check_output(args, stderr=subprocess.DEVNULL, timeout=4)
    except (OSError, subprocess.SubprocessError):
        return {"available": False, "events": []}
    now = int(time.time())
    rows, skipped = [], 0
    lines = data.splitlines()
    for line in lines[-MAX_LOG:]:
        try:
            item = _entry(json.loads(line), now)
        except (ValueError, RecursionError):
            item = None
        if item:
            rows.append(item)
        else:
            skipped += 1
    return dict(available=True, events=rows[::-1], partial=bool(skipped or len(lines) >= MAX_LOG))


def _kind(row):
    """Partition the local audit trail without collecting raw user or command text."""
    action = row["operation"].split(".", 1)[0]
    if action in ("update", "xray", "rollback", "firmware"):
        return "update"
    if row["origin"] == "installer" or action in ("setup", "rebind"):
        return "install"
    if row["origin"] in ("monitor", "notify"):
        return "event"
    return "audit"


def feed(base, system):
    """Combine the two bounded views. A controller outage must not hide application events."""
    actions = events.recent(200, base)
    rows = [dict(time=row["time"], origin="installer" if row["origin"] == "cli" and row["operation"] == "setup"
                 else row["origin"], profile=row["profile"],
                 operation=row["operation"] if row["operation"] in ACTIONS else "other",
                 level="ok" if row["ok"] else "error") for row in actions]
    for row in rows:
        row["kind"] = _kind(row)
    rows.extend(system["events"])
    rows.sort(key=lambda row: row["time"], reverse=True)
    return dict(time=int(time.time()), events=rows, journal=system["available"],
                limited=bool(len(actions) == 200 or system.get("partial")))


def select(view, *, source=None, level=None, profile=None, hours=None, kind=None):
    if ((source is not None and source not in SOURCES) or (level is not None and level not in LEVELS)
            or (kind is not None and kind not in events.KINDS)
            or (profile is not None and profile not in chain.SLOTS)
            or (hours is not None and hours not in (1, 24, 168))):
        raise ValueError("Проверьте фильтры журнала.")
    now = view["time"]
    result = [row for row in view["events"]
              if (not source or row["origin"] == source) and (not level or row["level"] == level)
              and (not kind or row.get("kind", "service") == kind)
              and (not profile or row["profile"] == profile)
              and (not hours or 0 <= now - row["time"] <= hours * 3600)]
    counts = Counter(row["level"] for row in result)
    return dict(view, events=result, counts={k: counts[k] for k in LEVELS}, sampled=len(view["events"]))


def log_text(rows):
    return "".join("\t".join((time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(row["time"])),
                              row["level"], row["origin"], row["profile"] or "-", row["operation"])) + "\n"
                   for row in rows)


def _dict(value):
    return value if isinstance(value, dict) else {}


def _flag(value):
    return value if isinstance(value, bool) else None


def _checks(row, keys):
    return {key: _flag(row[key]) for key in keys if key in row}


def _version(value):
    return value if isinstance(value, str) and VERSION.fullmatch(value) else None


def _audit(raw):
    """Rebuild the payload from fixed identifiers. Do not copy future audit additions by default."""
    checks = _checks(_dict(raw.get("checks")), SYSTEM)
    profiles = {}
    observations = list(checks.values())
    for slot in chain.SLOTS:
        row = _dict(_dict(raw.get("profiles")).get(slot))
        if not row:
            continue
        tests = _checks(_dict(row.get("checks")), ROUTE)
        observations.extend(tests.values())
        channels = {}
        for role in chain.ROLES:
            data = _dict(_dict(row.get("channels")).get(role))
            if data:
                channels[role] = {key: _flag(data.get(key)) for key in CHANNEL}
                observations.extend(channels[role].values())
        profiles[slot] = dict(enabled=_flag(row.get("enabled")), checks=tests, channels=channels)
    counts = {key: observations.count(value) for key, value in (("passed", True), ("failed", False), ("unknown", None))}
    return dict(version=_version(raw.get("version")), xray=_version(raw.get("xray")),
                checks=checks, profiles=profiles, counts=counts,
                ok=bool(raw.get("ok") is True and profiles and not counts["failed"] and not counts["unknown"]))


def _live(base, runtime):
    """Only fixed profile and role names and tightly bounded observations, never a rail or priority ID."""
    try:
        snapshot = metrics.snapshot(base, runtime)
    except host_audit.FAILURES:
        return None
    result = {}
    for slot in chain.SLOTS:
        row = _dict(_dict(snapshot.get("profiles")).get(slot))
        if row.get("enabled") is not True:
            continue
        role = row.get("active")
        channels = {}
        if row.get("ready") is True:
            for name in chain.ROLES:
                channel = _dict(_dict(row.get("channels")).get(name))
                if not channel:
                    continue
                ms, loss = channel.get("latency_seconds"), channel.get("probe_loss_ratio")
                channels[name] = dict(ms=round(ms * 1000) if type(ms) in (float, int) and 0 <= ms <= 120 else None,
                                      loss_pct=round(loss * 100, 1) if type(loss) in (float, int) and 0 <= loss <= 1 else None)
        result[slot] = dict(ready=_flag(row.get("ready")), active=role if isinstance(role, str) and role in channels else None,
                            kill_switch=_flag(row.get("kill_switch")), emergency_wan=_flag(row.get("emergency_wan")),
                            ipv6_active=_flag(row.get("ipv6_active")), channels=channels)
    return result


def report(base=config.BASE, runtime=config.RUN):
    """Share only counts from logs, with no exact event times, operation strings or messages."""
    audit = _audit(host_audit.inspect(base, runtime))
    live = _live(base, runtime)
    system = journal()
    view = feed(base, system)
    sources = {}
    for source in SOURCES:
        counts = Counter(row["level"] for row in view["events"] if row["origin"] == source)
        if counts:
            sources[source] = {key: counts[key] for key in LEVELS}
    return dict(schema=1, audit=audit, profiles=live,
                logs=dict(journal=view["journal"], limited=view["limited"], sources=sources))


def cached(action, base=config.BASE, runtime=config.RUN):
    """Each service has its own single consumer. Keep the read cache local and short lived."""
    if action not in ("journal", "support"):
        raise ValueError("Недопустимый вид отчёта.")
    with _lock:
        item = _cache.get(action)
        now = time.monotonic()
        if item and item[:2] == (base, runtime) and 0 <= now - item[2] < (15 if action == "journal" else 30):
            return item[3]
    data = journal() if action == "journal" else report(base, runtime)
    with _lock:
        _cache[action] = (base, runtime, time.monotonic(), data)
    return data
