"""Export an allowlisted snapshot of the routing workers' telemetry."""

import hashlib
import hmac
import math
import re
import secrets
import time

from . import chain, config, guard_policy, profiles, wan

TOKEN_FILE = "metrics.auth"
HEALTH_FILE = "router-health.json"
_HEALTH = (
    ("healthy", "healthy", "All monitored checks and enabled channels are healthy."),
    ("issues", "issues", "Current observed system, channel and protection issues."),
)
_BEARER = re.compile(r"(?i:Bearer) ([A-Za-z0-9_-]{43})")
_PROFILE = (
    ("enabled", "profile_enabled", "Profile configured and enabled."),
    ("ready", "profile_ready", "Profile has a current worker snapshot."),
    ("kill_switch", "kill_switch", "IPv4 blackhole and marked IPv4 and IPv6 forwarding guards verified."),
    ("ipv6_active", "ipv6_active", "Selected VLESS channel forwards marked IPv6."),
    ("emergency_wan", "emergency_wan", "Profile has a temporary direct WAN route."),
    ("native_ipv4", "native_ipv4", "Profile allows existing UniFi IPv4 forwarding on the bound WAN."),
    ("native_ipv6", "native_ipv6", "Profile allows existing UniFi IPv6 forwarding on the bound WAN."),
)
_CHANNEL = (
    ("active", "channel_active", "Channel selected for routing."),
    ("up", "channel_up", "Channel passed the latest health probe."),
    ("latency_seconds", "channel_latency_seconds", "Last successful HTTPS target latency in seconds."),
    ("probe_duration_seconds", "channel_probe_duration_seconds", "Last HTTPS check including failed targets, in seconds."),
    ("probe_loss_ratio", "channel_probe_loss_ratio", "Fraction of failed HTTPS checks in the current window."),
    ("probe_failure_streak", "channel_probe_failure_streak", "Consecutive failed channel checks."),
    ("probe_samples", "channel_probe_samples", "Actual HTTPS checks in the current window."),
    ("probe_rx", "channel_probe_rx", "Last cycle used inbound traffic and a previous HTTPS observation."),
    ("probe_age_seconds", "channel_probe_age_seconds", "Age of the latest real HTTPS probe."),
    ("probe_fallbacks", "channel_probe_fallbacks", "Successful fallback HTTPS checks in the current window."),
    ("probe_deferred", "channel_probe_deferred_total", "Active checks deferred on inbound payload.", "counter"),
    ("doh_ok", "channel_doh_ok", "Active channel passed all enabled background DoH checks."),
    ("doh_age_seconds", "channel_doh_age_seconds", "Age of the active channel's last DoH check in seconds."),
    ("doh_primary_ok", "channel_doh_primary_ok", "Configured primary DoH resolver answered correctly."),
    ("doh_secondary_ok", "channel_doh_secondary_ok", "Configured backup DoH resolver answered correctly."),
    ("mtu_bytes", "channel_mtu_bytes", "Current tunnel MTU in bytes."),
    ("rx_bytes", "channel_receive_bytes_total", "Bytes received by the current tunnel interface.", "counter"),
    ("tx_bytes", "channel_transmit_bytes_total", "Bytes sent by the current tunnel interface.", "counter"),
    ("rx_bps", "channel_receive_bits_per_second", "Tunnel receive rate in bits per second."),
    ("tx_bps", "channel_transmit_bits_per_second", "Tunnel transmit rate in bits per second."),
    ("rss_bytes", "channel_process_resident_memory_bytes", "Resident memory of the Xray process in bytes."),
    ("memory_limit_bytes", "channel_memory_limit_bytes", "Verified cgroup memory limit for this Xray in bytes."),
    ("memory_current_bytes", "channel_memory_current_bytes", "Memory charged to this Xray cgroup in bytes."),
    ("oom_kills", "channel_oom_kills_total", "OOM kills in this Xray cgroup.", "counter"),
    ("cpu_ratio", "channel_process_cpu_ratio", "Xray CPU usage as a fraction of one logical CPU."),
)
_HOST = (
    ("cpu_ratio", "host_cpu_ratio", "Router CPU usage as a fraction of all logical CPUs."),
    ("memory_total_bytes", "host_memory_total_bytes", "Total router memory in bytes."),
    ("memory_used_bytes", "host_memory_used_bytes", "Used router memory in bytes."),
    ("disk_total_bytes", "host_disk_total_bytes", "Total size of the data filesystem in bytes."),
    ("disk_free_bytes", "host_disk_free_bytes", "Available space on the data filesystem in bytes."),
    ("temperature_c", "host_temperature_celsius", "Hottest reported router thermal zone in Celsius."),
    ("uptime_seconds", "host_uptime_seconds", "Router uptime in seconds."),
)


def _digest(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def issue_token(directory=config.BASE):
    token = secrets.token_urlsafe(32)
    config.save(directory / TOKEN_FILE, {"sha256": _digest(token)})
    return token


def revoke_token(directory=config.BASE):
    (directory / TOKEN_FILE).unlink(missing_ok=True)


def authorized(headers, directory):
    if len(headers) != 1 or not (match := _BEARER.fullmatch(headers[0])):
        return False
    try:
        stored = _row(config.read(directory / TOKEN_FILE, {})).get("sha256")
    except (OSError, ValueError):
        return False
    return (isinstance(stored, str) and bool(re.fullmatch(r"[a-f0-9]{64}", stored))
            and hmac.compare_digest(stored, _digest(match[1])))


def _row(value):
    return value if isinstance(value, dict) else {}


def _number(value, scale=1):
    if type(value) is int and 0 <= value <= 2**64 - 1:
        return value if scale == 1 else value / scale
    if type(value) is float and math.isfinite(value) and value >= 0:
        return value / scale
    return None


def _version(path):
    try:
        return path.stat().st_mtime_ns
    except FileNotFoundError:
        return None


def _state(path, generation, runtime):
    state = _row(config.read(runtime / "state.json", {}))
    stamp = _number(state.get("stamp"))
    if (generation is not None and generation == state.get("generation") == _version(path)
            and stamp is not None and 0 <= time.monotonic() - stamp <= 25):
        return state
    return {}


def _doh(sample):
    """Expose only current verdicts. Never include resolver names or addresses."""
    result = dict(doh_ok=None, doh_age_seconds=None, doh_primary_ok=None, doh_secondary_ok=None)
    stamp = _number(sample.get("stamp"))
    if stamp is None or type(sample.get("ok")) is not bool:
        return result
    age = time.monotonic() - stamp
    if not 0 <= age <= 75:
        return result
    result.update(doh_ok=sample["ok"], doh_age_seconds=round(age))
    checks = _row(sample.get("resolvers"))
    for key in ("primary", "secondary"):
        probe = _row(checks.get(key))
        if probe:
            result["doh_" + key + "_ok"] = (probe.get("error") is None
                                             and type(probe.get("ms")) is int and 0 < probe["ms"] <= 60000)
    return result


def _profile(enabled, state, names):
    active = state.get("active")
    telemetry = _row(state.get("telemetry"))
    channels = {}
    for role, name in zip(chain.ROLES, names):
        row = _row(_row(telemetry.get("channels")).get(name))
        latency = _number(_row(state.get("latency")).get(name), 1000)
        quality = _row(_row(state.get("quality")).get(name))
        channels[role] = {
            "probe_loss_ratio": _number(quality.get("loss_pct"), 100),
            "probe_samples": _number(quality.get("samples")),
            "probe_failure_streak": _number(_row(state.get("failure_streak")).get(name)),
            "probe_rx": quality.get("source") == "rx",
            "probe_age_seconds": _number(quality.get("age_seconds")),
            "probe_fallbacks": _number(quality.get("fallbacks")),
            "probe_deferred": _number(quality.get("skipped")),
            "active": active == name,
            "up": latency is not None,
            "latency_seconds": latency,
            "probe_duration_seconds": _number(quality.get("last_total_ms"), 1000),
            **_doh(_row(quality.get("doh")) if enabled and active == name and latency is not None else {}),
            "mtu_bytes": _number(_row(state.get("mtu_actual")).get(name)),
            **{key: _number(row.get(key)) for key in ("rx_bytes", "tx_bytes", "rx_bps", "tx_bps")},
            "rss_bytes": _number(row.get("rss")),
            **{key: _number(row.get(key)) for key in ("memory_limit_bytes", "memory_current_bytes", "oom_kills")},
            "cpu_ratio": _number(row.get("cpu"), 100),
        }
    ipv6_active = bool(enabled and active in names and _row(state.get("ipv6")).get("active") == active)
    native = guard_policy.live_mode(state) if enabled and active in names else None
    return {"enabled": enabled, "ready": bool(state), "ipv6_active": ipv6_active, "emergency_wan": bool(enabled and wan.leased(state)),
            "native_ipv4": native in ("ipv4", "both"), "native_ipv6": native in ("ipv6", "both"),
            "kill_switch": wan.protection(state) if enabled else None,
            "active": next((role for role, row in channels.items() if row["active"]), None),
            "channels": channels}


def primary_state(directory, runtime):
    """Read primary settings with a fresh worker state from the same revision, if any."""
    path = directory / "config.json"
    generation = _version(path)
    entry = _row(config.read(path, {}))
    return entry, _state(path, generation, runtime) if entry.get("main") else {}


def _health(runtime, rows):
    """Merge the collector's small, bounded summary with current per-profile readings."""
    try:
        sample = _row(config.read(runtime / HEALTH_FILE, {}))
    except (OSError, ValueError, RecursionError):
        sample = {}
    stamp, wall = _number(sample.get("stamp")), _number(sample.get("time"))
    count = sample.get("warnings")
    fresh = (stamp is not None and 0 <= time.monotonic() - stamp <= 150
             and wall is not None and 0 <= time.time() - wall <= 150
             and type(count) is int and 0 <= count <= 64)
    issues = count if fresh else 0
    complete = fresh and sample.get("complete") is True
    enabled = [row for row in rows.values() if row["enabled"]]
    critical = False
    for row in enabled:
        if not row["ready"]:
            complete = False
            continue
        if row["kill_switch"] is None:
            complete = False
        elif row["kill_switch"] is False:
            issues += 1
            if not (row.get("native_ipv4") or row.get("native_ipv6")):
                critical = True
        failed = sum(not ch["up"] for ch in row["channels"].values())
        issues += failed
        if not row["active"]:
            critical = True
            if not failed and not row["emergency_wan"]:
                issues += 1
    complete = bool(enabled and complete)
    status = "critical" if critical else "warning" if issues else "ok" if complete else "unknown"
    return {"status": status, "complete": complete, "healthy": status == "ok" if status != "unknown" else None,
            "issues": issues if issues or complete else None}


def snapshot(directory=config.BASE, runtime=config.RUN, *, sources=None):
    """Keep the internal collector on the same validated revisions as the public snapshot."""
    entry, state = primary_state(directory, runtime)
    if sources is not None:
        sources["primary"] = (entry, state)
    enabled = bool(entry.get("main"))
    result = {"primary": _profile(enabled, state, chain.names("primary", entry))}
    host = _row(state.get("telemetry"))
    path = directory / profiles.REGISTRY
    generation = _version(path)
    for profile, entry in sorted(profiles.read_registry(directory).items()):
        enabled = entry.get("enabled") is True
        state = _state(path, generation, runtime / ("profile-" + profile)) if enabled else {}
        if sources is not None:
            sources[profile] = (entry, state)
        result[profile] = _profile(enabled, state, chain.names(profile, entry))
        if not host:
            host = _row(state.get("telemetry"))
    memory = _row(host.get("memory"))
    return {"profiles": result, "health": _health(runtime, result), "host": {
        "cpu_ratio": _number(host.get("cpu"), 100),
        "memory_total_bytes": _number(memory.get("total")),
        "memory_used_bytes": _number(memory.get("used")),
        "disk_total_bytes": _number(_row(host.get("disk")).get("total")),
        "disk_free_bytes": _number(_row(host.get("disk")).get("free")),
        "temperature_c": _number(host.get("temperature_c")),
        "uptime_seconds": _number(host.get("uptime_seconds")),
    }}


def prometheus(data):
    rows = {
        _HOST: [("", data["host"])],
        _HEALTH: [("", data["health"])],
        _PROFILE: [(f'{{profile="{profile}"}}', row) for profile, row in data["profiles"].items()],
        _CHANNEL: [(f'{{profile="{profile}",role="{role}"}}', channel)
                   for profile, row in data["profiles"].items()
                   for role, channel in row["channels"].items()],
    }
    lines = []
    for definitions, samples in rows.items():
        for key, suffix, description, *kind in definitions:
            name = "udr_vless_" + suffix
            lines.extend((f"# HELP {name} {description}", f"# TYPE {name} {kind[0] if kind else 'gauge'}"))
            for label, sample in samples:
                value = sample[key]
                if value is not None:
                    lines.append(f"{name}{label} {int(value) if type(value) is bool else value}")
    return "\n".join(lines) + "\n"
