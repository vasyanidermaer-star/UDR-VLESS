"""Control optional workers without stopping PBR, protection or the monitor."""
import re
import secrets
import threading
import time

from . import chain, config, events

FILE = "modules.json"
NAMES = ("notify", "bot", "mqtt", "reports", "accounting", "exporter")
OPS = ("pause", "resume", "restart")
ACTIONS = tuple(f"{op}.{name}" for name in NAMES for op in OPS)
POLL = 1.0
_state = {}
_mutex = threading.Lock()
BAD = "Проверьте настройки фоновых модулей по SSH."
CHANGED = "Состояние модулей изменилось. Повторите сверку."


def read(base):
    data = config.read_settings(base / FILE, limit=8192, default={}, error=BAD)
    if set(data) - set(NAMES):
        raise ValueError(BAD)
    for row in data.values():
        if (not isinstance(row, dict) or set(row) != {"enabled", "generation"}
                or type(row["enabled"]) is not bool or not isinstance(row["generation"], str)
                or not re.fullmatch("[0-9a-f]{32}", row["generation"])):
            raise ValueError(BAD)
    return data


def _entry(data, name):
    return data.get(name, dict(enabled=True, generation=""))


def view(base):
    data = read(base)
    rows, allowed = {}, []
    with _mutex:
        for name in NAMES:
            row = _entry(data, name)
            state, generation = _state.get((base, name), ("unknown", ""))
            if state != "unknown" and generation != row["generation"]:
                state = "pending"
            rows[name] = dict(enabled=row["enabled"], state=state)
            for op in (("pause", "restart") if row["enabled"] else ("resume",)):
                allowed.append(f"{op}.{name}")
    return dict(items=rows, expected=chain.revision(data), allowed=allowed)


def validate(fields):
    if (not isinstance(fields, dict) or set(fields) != {"action", "expected"}
            or fields["action"] not in ACTIONS or not isinstance(fields["expected"], str)
            or not re.fullmatch("[0-9a-f]{64}", fields["expected"])):
        raise ValueError("Выберите фоновый модуль и повторите сверку.")


def change(fields, base, origin="panel"):
    from . import core, service_jobs
    validate(fields)
    action = fields["action"]
    op, name = action.split(".")
    with service_jobs._exclusive(base), core._lock(base / ".config.lock"):
        if (service_jobs._last(base) or {}).get("running"):
            raise ValueError(service_jobs.BUSY)
        current = view(base)
        if action not in current["allowed"] or fields["expected"] != current["expected"]:
            raise ValueError(CHANGED)
        data = read(base)
        data[name] = dict(enabled=op != "pause", generation=secrets.token_hex(16))
        if not events.record(origin, "module." + action, True, directory=base):
            raise ValueError("Не удалось записать запрос в журнал.")
        core._set(base, FILE, data)
        return view(base)


class _Stop:
    """A worker sees its own restart, pause and global shutdown as a single event."""
    def __init__(self, shutdown, name, base, row):
        self.shutdown, self.name, self.base, self.row = shutdown, name, base, row

    def is_set(self):
        if self.shutdown.is_set():
            return True
        try:
            return self.row != _entry(read(self.base), self.name)
        except (ValueError, OSError, RecursionError):
            return True

    def wait(self, timeout=None):
        end = None if timeout is None else time.monotonic() + timeout
        while not self.is_set():
            delay = POLL if end is None else min(POLL, end - time.monotonic())
            if delay <= 0:
                return False
            if self.shutdown.wait(delay):
                return True
        return True


def supervise(stop, name, target, base, runtime):
    """Run each incarnation on the same thread, including all its finalizers."""
    if name not in NAMES:
        raise ValueError(BAD)
    key = (base, name)
    def mark(state, generation=""):
        with _mutex:
            _state[key] = (state, generation)

    try:
        while not stop.is_set():
            try:
                row = _entry(read(base), name)
            except (OSError, ValueError, RecursionError):
                mark("failed")
                stop.wait(POLL)
                continue
            if not row["enabled"]:
                mark("paused", row["generation"])
                stop.wait(POLL)
                continue
            guard = _Stop(stop, name, base, row)
            mark("running", row["generation"])
            try:
                target(guard, base, runtime)
            except Exception:
                # A broken optional integration must neither kill the controller
                # nor expose endpoint/credential details in the log.
                events.record("monitor", "module." + name, False, directory=base)
            if not guard.is_set():
                mark("failed", row["generation"])
                guard.wait(10)
    finally:
        with _mutex:
            _state.pop(key, None)
