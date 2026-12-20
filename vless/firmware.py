"""Observe UniFi releases and resume an interrupted registration from /data.

Only the primary worker, the optional boot hook and an explicit LAN/SSH
recovery can start a pass. The installer lock serializes all three.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import time

from . import boot, config, core, events, package, selftest, upgrade

FILE = "firmware.json"
VERSION = re.compile(r"[0-9][0-9a-zA-Z.+~:_-]{0,95}")
STARTUP, PERIOD, SETTLE = 20, 900, 20
PEER_WAIT = 40
ERRORS = (OSError, ValueError, RuntimeError, TypeError, RecursionError, KeyError, AttributeError, OverflowError)


def _query(*args):
    try:
        p = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=4)
        return p.stdout.decode("ascii").strip() if p.returncode == 0 else ""
    except (OSError, UnicodeError, subprocess.SubprocessError):
        return ""


def versions():
    os_version = _query("/usr/bin/ubnt-device-info", "firmware").removeprefix("v")
    network = None
    for name in ("unifi", "unifi-native", "unifi-network"):
        query = _query("/usr/bin/dpkg-query", "-W", "-f=${db:Status-Status} ${Version}", name)
        state, _, value = query.partition(" ")
        if state == "installed" and VERSION.fullmatch(value):
            network = value
            break
    return dict(os=os_version if VERSION.fullmatch(os_version) else None, network=network)


def _valid_versions(value):
    return (isinstance(value, dict) and set(value) == {"os", "network"}
            and all(v is None or isinstance(v, str) and VERSION.fullmatch(v) for v in value.values()))


def _read(base):
    path = base / FILE
    try:
        meta = path.lstat()
        value = json.loads(package.read(path, 4096))
    except FileNotFoundError:
        return None
    if not (meta.st_uid == os.geteuid() and meta.st_nlink == 1 and not meta.st_mode & 0o022
            and isinstance(value, dict)
            and set(value) == {"confirmed", "observed", "phase", "reason", "problem", "remaining", "attempts", "time"}
            and (value["confirmed"] is None or _valid_versions(value["confirmed"]))
            and _valid_versions(value["observed"])
            and value["phase"] in ("registering", "checking", "retry", "ready")
            and value["reason"] in ("initial", "update", "repair")
            and value["problem"] in (None, "versions", "registration", "selftest")
            and isinstance(value["remaining"], list)
            and all(item in upgrade.SERVICES for item in value["remaining"])
            and len(value["remaining"]) == len(set(value["remaining"]))
            and type(value["attempts"]) is int and 0 <= value["attempts"] <= 9999
            and type(value["time"]) is int and 0 <= value["time"] < 2**35
            and (value["phase"] != "ready" or (not value["remaining"] and value["confirmed"] == value["observed"]))
            and (value["phase"] != "retry" or (value["problem"] and value["attempts"]))):
        raise ValueError("Повреждено состояние восстановления UDR-VLESS.")
    return value


def status(base=config.BASE):
    try:
        return _read(base) or {"phase": "unknown"}
    except ERRORS:
        return {"phase": "invalid"}


def _save(base, state, phase):
    state.update(phase=phase, time=int(time.time()))
    config.save(base / FILE, state)
    upgrade._sync_dir(base)


def _healthy(base, runtime, units, link):
    if boot._link(base, link) != "installed":
        return False
    if any(boot.unit_state(base, units, name) != "match" for name in upgrade.SERVICES):
        return False
    report = selftest.report(base, runtime)
    if not report["ok"] or "primary" not in report["profiles"]:
        return False
    for view in report["profiles"].values():
        if view["enabled"]:
            result = view["diagnosis"]
            if ("pbr_reconcile" in result["causes"] or not view["active"]
                    or result["channels"][view["active"]]["status"] != "up"):
                return False
    # A disabled panel may be an intentional administrative decision.
    if (base / "web.json").is_file() and not report["panel_active"]:
        result = upgrade.service("is-enabled", "udr-vless-web", check=False)
        if result.stdout.strip() != b"disabled":
            return False
    return True


def check(base, runtime, units, link, *, defer=False, explicit=False, observed=None):
    """One bounded pass under install.lock. No waits for network convergence here."""
    before = _read(base)
    confirmed = before and before["confirmed"]
    now = versions() if observed is None else observed
    pending = before and before["phase"] != "ready"
    complete = bool(any(now.values()) and all(now[k] or not v for k, v in (confirmed or {}).items()))
    changed = confirmed and any(v and confirmed[k] and v != confirmed[k] for k, v in now.items())
    # Files can disappear after a successful version check. An idle pass
    # only checks their presence, without systemd or persistent writes.
    missing = []
    for name in upgrade.SERVICES:
        target = units / (name + ".service")
        if not target.is_symlink() and not target.exists():
            missing.append(name)
    lost = bool(missing) or boot._link(base, link) == "missing"
    if not explicit and not pending and not lost and confirmed == now:
        return before
    reason = "repair" if lost else "initial"
    if pending:
        reason = before["reason"]
    if changed:
        reason = "update"
    resume = before["remaining"] if pending else []
    state = dict(confirmed=confirmed, observed=now, reason=reason,
                 attempts=before["attempts"] if pending else 0, problem=None,
                 remaining=[n for n in upgrade.SERVICES if n in missing or n in resume])
    problem = "registration"
    try:
        # Keep the original set, even if a previous attempt copied the files
        # and lost power before daemon-reload, enable or start succeeded.
        if state["remaining"] or lost:
            _save(base, state, "registering")
        result = boot.restore(base, units, "boot", link, resume=state["remaining"])
        if any(not boot._enabled(name) for name in result["services"]):
            raise RuntimeError
        state["remaining"] = []
        if defer or result["services"]:
            _save(base, state, "checking")
            return state
        if not complete:
            problem = "versions"
            raise RuntimeError
        problem = "selftest"
        if not _healthy(base, runtime, units, link):
            raise RuntimeError
    except core.LockBusy:
        # A concurrent edit is transient and should not produce an alarm.
        raise
    except ERRORS:
        state.update(attempts=min(state["attempts"] + 1, 9999), problem=problem)
        _save(base, state, "retry")
        if state["attempts"] == 1:
            events.record("monitor", "firmware.failed", False, directory=base)
        return state
    if not pending and not lost and now == confirmed:
        return before
    state["confirmed"] = now
    _save(base, state, "ready")
    if state["reason"] != "initial" or state["attempts"]:
        events.record("monitor", "firmware.restored", True, directory=base)
    return state


def _reported(path):
    # A worker can already be protecting its table while all its VLESS
    # channels are waiting for launch. An active or failed check is final
    # for scheduling purposes. Only _healthy can actually confirm a version.
    state = config.read_settings(path, limit=1024 * 1024, default=None, error="Invalid monitor report.")
    if state is None:
        return False
    quality = state.get("quality")
    return bool(state.get("active") or not isinstance(quality, dict) or not quality
                or not all(isinstance(item, dict) and item.get("source") in ("queued", "starting")
                           for item in quality.values()))


def _await_reports(base, runtime, stop=None):
    """Allow late workers to publish their first report, outside install.lock.

    The files are just a scheduling hint. Only the normal selftest can accept
    a version. Never postpone a retry after an actual failed check.
    """
    from . import profiles
    try:
        if status(base)["phase"] != "checking" or not (base / "config.json").is_file():
            return
        reports = [runtime / "state.json"]
        workers = 0
        for slot, profile in profiles.read_registry(base).items():
            if profile.get("enabled"):
                reports.append(runtime / ("profile-" + slot) / "state.json")
                if "shared" not in profile:
                    workers += 1
        # The first two independent secondary profiles can start immediately.
        # Budget one settling interval per additional pair, at most three.
        batches = min(3, max(0, (workers - 1) // profiles.COLD_START_SLOTS))
        for _ in range((2 + batches) * SETTLE):
            reports = [path for path in reports if not _reported(path)]
            if not reports or status(base)["phase"] != "checking":
                return
            if stop is None:
                time.sleep(1)
            elif stop.wait(1):
                return
    except ERRORS:
        # check() handles invalid installations and reports the failure.
        return


def recover(base=config.BASE, runtime=config.RUN, units=boot.UNITS, link=boot.LINK):
    """Explicit one-shot recovery via SSH, even when both services are gone."""
    with core._lock(base / "install.lock"):
        state = check(base, runtime, units, link, explicit=True)
    if state["phase"] != "checking":
        return state
    # The newly started primary may have finished, or be carrying out the
    # very same verification. Never hold the installer lock over this wait.
    time.sleep(SETTLE)
    _await_reports(base, runtime)
    # A peer may need to validate nine profiles while holding install.lock.
    # Only the post-registration pass waits for it. Never take a missing
    # report or a busy lock as success, or sleep inside the lock.
    for attempt in range(PEER_WAIT + 1):
        try:
            with core._lock(base / "install.lock"):
                current = _read(base)
                if current and current["phase"] in ("ready", "retry"):
                    return current
                return check(base, runtime, units, link, explicit=True)
        except core.LockBusy:
            if attempt == PEER_WAIT:
                raise
            time.sleep(1)


def _delay(state):
    if state["phase"] == "ready":
        return PERIOD
    if state["phase"] == "retry":
        return min(PERIOD, 60 * 2 ** min(4, state["attempts"] - 1))
    return SETTLE


def run(stop, base, runtime):
    # A lab monitor or a secondary checkout must never write the host's units.
    if (base != Path("/data/udr-vless") or runtime != Path("/run/udr-vless")
            or Path(__file__).resolve() != base / "app/vless/firmware.py"):
        return
    _watch(stop, base, runtime, boot.UNITS, boot.LINK)


def _watch(stop, base, runtime, units, link):
    delay = STARTUP
    while not stop.wait(delay):
        try:
            if delay in (STARTUP, SETTLE):
                _await_reports(base, runtime, stop)
                if stop.is_set():
                    break
            observed = versions()
            if stop.is_set():
                return
            with core._lock(base / "install.lock"):
                state = check(base, runtime, units, link, observed=observed)
            delay = _delay(state)
        except ERRORS:
            # Busy installer or unreadable local state. Do not disturb routing,
            # overwrite invalid data or consume a version on this path.
            delay = 60
