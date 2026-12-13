"""An explicitly confirmed UDR reboot must not race a release or a VPS change."""
from contextlib import ExitStack
from pathlib import Path
import subprocess
import threading
import time

from . import app_jobs, config, core, core_jobs, events, maintenance

DELAY = 5


def uptime():
    return float(Path("/proc/uptime").read_text(encoding="ascii").split()[0])


def _commit(origin, base, locks):
    with locks:
        time.sleep(DELAY)
        try:
            subprocess.run(["systemctl", "--no-block", "reboot"], check=True, timeout=8, capture_output=True)
        except (OSError, subprocess.SubprocessError):
            events.record(origin, "reboot.failed", False, directory=base)
            return
        # The controller will be stopped during shutdown. Keep the locks
        # until then, with a bound in case shutdown was cancelled externally.
        time.sleep(30)


def schedule(origin, base=config.BASE):
    if origin not in ("panel", "mqtt"):
        raise ValueError("Недопустимый источник команды.")
    if uptime() < 600:
        raise ValueError("Перезагрузка доступна через 10 минут после запуска UDR.")
    with ExitStack() as held:
        # Non-blocking, shared with the CLI, web jobs and the installer.
        for name in (".app-job.lock", ".xray-job.lock", "install.lock", ".config.lock"):
            held.enter_context(core._lock(base / name))
        if (any((jobs.last(base) or {}).get("running") for jobs in (app_jobs, core_jobs))
                or (base / core.PENDING).exists() or (base / maintenance.FILE).exists()):
            raise ValueError("Сначала завершите обновление или восстановление.")
        if not events.record(origin, "reboot.request", True, directory=base):
            raise ValueError("Не удалось записать запрос в журнал.")
        locks = held.pop_all()
        try:
            threading.Thread(target=_commit, args=(origin, base, locks), daemon=True, name="udr-reboot").start()
        except (OSError, RuntimeError):
            locks.close()
            events.record(origin, "reboot.failed", False, directory=base)
            raise ValueError("Не удалось запланировать перезагрузку.") from None
    return {"delay": DELAY}
