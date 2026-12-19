"""Password-confirmed UDR-VLESS service operations, independent of both restarted units."""
from contextlib import contextmanager, ExitStack
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vless import app_jobs, boot, chain, config, core, core_jobs, events, maintenance, package, profiles, upgrade

UNIT = "udr-vless-service-maintenance"
JOB = "service-job.json"
ACTIONS = (*upgrade.SERVICES, "repair", "baseline", "dedup")
CHANGED = "Состояние служб изменилось. Повторите сверку."
BUSY = "Завершите обслуживание UDR-VLESS и повторите сверку."


def validate(fields):
    if (not isinstance(fields, dict) or set(fields) != {"action", "expected"}
            or fields["action"] not in ACTIONS or not isinstance(fields["expected"], str)
            or not package.SHA.fullmatch(fields["expected"])):
        raise ValueError("Выберите службу UDR-VLESS и повторите сверку.")


def _last(base):
    job = core._read(base, JOB)
    if not job or job.get("action") not in ACTIONS:
        return None
    age = time.time() - job.get("started", 0)
    if job.get("running") and not 0 <= age < 300:
        return dict(job, running=False, ok=False)
    return job


def snapshot(base, units, link):
    verified = boot.validate_install(base)
    names = boot._required(base)
    state = {name: boot.unit_state(base, units, name) for name in upgrade.SERVICES}
    if not names or any(s not in ("match", "missing") for s in state.values()):
        raise ValueError("Файл службы изменён. Проверьте его по SSH.")
    boot.require_units(base, units, state)
    cli = boot.status(base, link=link)["cli"]
    if cli == "foreign":
        raise ValueError("Проверьте назначение команды udr-vless по SSH.")
    details = {}
    actions = []
    for name in names:
        active = upgrade.service_state(name)
        enabled = boot._enabled(name)
        details[name] = dict(file=state[name], state=active, enabled=enabled)
        if active == "active" and state[name] == "match":
            actions.append(name)
    revisions = {}
    from vless import baseline
    for file in ("config.json", profiles.REGISTRY, "web.json", baseline.FILE):
        try:
            revisions[file] = (base / file).stat().st_mtime_ns
        except FileNotFoundError:
            pass
    if "config.json" in revisions and "udr-vless" in actions:
        actions.extend(("baseline", "dedup"))
    return dict(expected=chain.revision([verified["sha256"], details, revisions, cli]),
                allowed=[*actions, "repair"], services=details)


def view(base=config.BASE, runtime=config.RUN, units=boot.UNITS, link=boot.LINK):
    from vless import modules
    report = boot.drift(base, runtime, units, link)
    try:
        report["modules"] = modules.view(base)
    except (OSError, ValueError, RecursionError):
        report["modules"] = {"error": modules.BAD}
    job = _last(base)
    if job:
        report["job"] = dict(action=job["action"], started=job["started"],
                             running=job.get("running") is True, ok=job.get("ok") is True)
    if report["services"] and not (job or {}).get("running"):
        try:
            snapshot_now = snapshot(base, units, link)
            if snapshot_now["services"] == report["services"]:
                report.update(snapshot_now)
                if not report["current_ok"] and "baseline" in report["allowed"]:
                    report["allowed"].remove("baseline")
        except (ValueError, RuntimeError, OSError):
            pass
    return report


@contextmanager
def _exclusive(base):
    with ExitStack() as held:
        for name in (".app-job.lock", ".xray-job.lock", "install.lock"):
            held.enter_context(core._lock(base / name))
        if (any((jobs.last(base) or {}).get("running") for jobs in (app_jobs, core_jobs))
                or (base / core.PENDING).exists() or (base / maintenance.FILE).exists()):
            raise ValueError(BUSY)
        yield


def _check(fields, base, units, link):
    current = snapshot(base, units, link)
    if fields["expected"] != current["expected"] or fields["action"] not in current["allowed"]:
        raise ValueError(CHANGED)


def launch(fields, base=config.BASE, units=boot.UNITS, link=boot.LINK, *, origin="panel"):
    validate(fields)
    if origin not in ("panel","bot") or origin == "bot" and fields["action"] not in upgrade.SERVICES:
        raise ValueError(CHANGED)
    with _exclusive(base), core._lock(base / ".config.lock"):
        if (_last(base) or {}).get("running"):
            raise ValueError(BUSY)
        _check(fields, base, units, link)
        key = secrets.token_hex(16)
        action = fields["action"]
        job = dict(fields, id=key, running=True, started=int(time.time()), origin=origin)
        if not events.record(origin, "service.request." + action, True, directory=base):
            raise ValueError("Не удалось записать запрос в журнал.")
        core._set(base, JOB, job)
        try:
            subprocess.run(["systemd-run", "--quiet", "--collect", "--unit=" + UNIT, "--property=UMask=0077",
                            "--property=RuntimeMaxSec=260", "/usr/bin/python3", "-IB",
                            str(base / "app/vless/service_jobs.py"), key, action, fields["expected"]],
                           timeout=12, capture_output=True, check=True)
        except (OSError, subprocess.SubprocessError):
            core._set(base, JOB, dict(job, running=False, ok=False))
            raise ValueError("Не удалось запустить обслуживание служб.") from None
    return dict(action=action, started=job["started"])


def worker(key, action, expected, base=config.BASE, units=boot.UNITS, link=boot.LINK):
    fields = dict(action=action, expected=expected)
    validate(fields)
    if not re.fullmatch("[0-9a-f]{32}", key):
        return False
    # Return the acknowledgement before a restart can close the user's HTTPS session.
    time.sleep(3)
    job = _last(base) or {}
    if (job.get("id") != key or not job.get("running") or job.get("action") != action
            or job.get("expected") != expected):
        return False
    ok = False
    try:
        with _exclusive(base):
            if _last(base) != job:
                return False
            if action in ("baseline", "dedup"):
                with core._lock(base / ".config.lock"):
                    _check(fields, base, units, link)
                    if action == "baseline":
                        ok = boot.drift(base, config.RUN, units, link, save=True)["ok"]
                        return ok
                # The monitor owns firewall writes. Do not retain its config lock while waiting.
                from vless import selftest
                ok = selftest.dedup(base, config.RUN)["ok"]
                return ok
            if action == "repair":
                boot.restore(base, units, "repair", link, preflight=lambda: _check(fields, base, units, link))
                affected = boot._required(base)
            else:
                with core._lock(base / ".config.lock"):
                    _check(fields, base, units, link)
                    upgrade.service("restart", action)
                affected = [action]
            time.sleep(2)
            ok = all(upgrade.service_state(name) == "active" for name in affected)
            if action == "repair":
                ok = ok and all(boot._enabled(name) for name in affected)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        ok = False
    finally:
        if (core._read(base, JOB) or {}).get("id") == key:
            core._set(base, JOB, dict(job, running=False, ok=ok))
            events.record("bot" if job.get("origin") == "bot" else "panel", "service.result." + action, ok, directory=base)
    return ok


if __name__ == "__main__":
    raise SystemExit(0 if len(sys.argv) == 4 and worker(*sys.argv[1:]) else 1)
