"""On-demand verification of full downloads through individual tunnel interfaces."""

import math
import subprocess

from . import chain, bench, config, profiles

SIZES = (1, 2, 3, 4)


def _sample(name, ip, size, timeout):
    result = {"ok": False, "http": None, "received": 0, "seconds": None, "first_byte_seconds": None}
    try:
        before, _ = bench.snapshot(name)
    except (OSError, ValueError):
        return dict(result, error="no_fresh_state")
    cmd = bench._download_command(name, ip, size, timeout,
                                  "%{http_code} %{size_download} %{time_total} %{time_starttransfer}")
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout + 3)
    except subprocess.TimeoutExpired:
        return dict(result, error="timeout")
    except OSError:
        return dict(result, error="curl_unavailable")
    try:
        http, downloaded, seconds, ttfb = proc.stdout.split()
        http, downloaded, seconds, ttfb = int(http), int(downloaded), float(seconds), float(ttfb)
        if not (0 <= downloaded <= size and math.isfinite(seconds) and math.isfinite(ttfb)
                and 0 <= ttfb <= seconds):
            raise ValueError
    except ValueError:
        return dict(result, error="invalid_result")
    result.update(http=http or None, received=downloaded,
                  seconds=round(seconds, 3), first_byte_seconds=round(ttfb, 3) if ttfb else None)
    try:
        after, _ = bench.snapshot(name)
    except (OSError, ValueError):
        return dict(result, error="tunnel_changed")
    if before != after:
        return dict(result, error="tunnel_changed")
    if proc.returncode == 28:
        return dict(result, error="timeout")
    if proc.returncode:
        return dict(result, error="curl_failed", curl_status=proc.returncode)
    if http != 200 or downloaded != size:
        return dict(result, error="incomplete")
    return dict(result, ok=True)


def run(profile="all", mib=3, samples=2, timeout=12):
    if profile not in ("all", "primary", *profiles.IDS) or mib not in SIZES:
        raise ValueError("Проверьте профиль и размер загрузки.")
    config.integer(samples, 1, 4, "Число проб")
    config.integer(timeout, 4, 25, "Таймаут HTTPS")
    enabled = {"primary": chain.names("primary", config.read(config.BASE / "config.json", {}))}
    enabled.update({slot: chain.names(slot, entry)
                    for slot, entry in sorted(profiles.read_registry().items()) if entry.get("enabled")})
    if profile != "all":
        if profile not in enabled:
            raise ValueError("Профиль VLESS не включён.")
        enabled = {profile: enabled[profile]}
    ip = config.resolve(bench.HOST)
    size = mib * bench.MIB
    rows = {slot: {role: [] for role in chain.roles(names)} for slot, names in enabled.items()}
    for iteration in range(samples):
        for slot, names in enabled.items():
            channels = list(zip(chain.ROLES, names))
            for role, name in (reversed(channels) if iteration % 2 else channels):
                rows[slot][role].append(_sample(name, ip, size, timeout))
    ok = all(probe["ok"] for channels in rows.values() for trials in channels.values() for probe in trials)
    return {"ok": ok, "target": bench.HOST, "bytes": size, "timeout_seconds": timeout, "profiles": rows}
