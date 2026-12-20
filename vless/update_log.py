"""Bounded private operation log. No process output, paths, request fields or exception text."""
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
import fcntl
import os
import re
import secrets
import stat

FILE = "update-operations.log"
LIMIT = 256 * 1024
ACTIONS = {"app": ("check", "channel", "verify", "apply", "rollback", "installer"),
           "xray": ("latest", "check", "update", "pinned", "rollback", "recover")}
STEPS = frozenset("""
    begin current target stable candidate beta branch metadata fetch package verify-xray
    local-copy download-xray check-config check-services snapshot stop replace units
    start health verify-state remember no-previous retained recover restored recovery-failed
    unchanged ready ok rejected busy interrupted io-error failed
""".split())
HEADER = "UDR-VLESS UTC | operation | component | action | step | version | sha256 | commit\n"
ROW = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z [0-9a-f]{12} "
                 r"(app|xray) ([a-z-]+) ([a-z-]+) (?:-|[0-9]{1,4}(?:\.[0-9]{1,4}){2}(?:-rc\.[0-9]{1,6})?) "
                 r"(?:-|[0-9a-f]{64}) (?:-|[0-9a-f]{40})")
_ACTIVE = ContextVar("update_operation", default=None)


def _valid(line):
    row = ROW.fullmatch(line)
    return bool(row and row[2] in ACTIONS[row[1]] and row[3] in STEPS)


@contextmanager
def _file(base, write):
    flags = os.O_RDWR | os.O_CREAT if write else os.O_RDONLY
    fd = os.open(base / FILE, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "r+b" if write else "rb") as stream:
        fcntl.flock(fd, (fcntl.LOCK_EX if write else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        meta = os.fstat(fd)
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid() or meta.st_nlink != 1
                or meta.st_mode & 0o077 or meta.st_size > LIMIT):
            raise ValueError("Проверьте журнал обновления.")
        yield stream


def text(base):
    try:
        with _file(base, False) as stream:
            lines = stream.read(LIMIT).decode("ascii", "replace").split("\n")
    except FileNotFoundError:
        lines = []
    return HEADER + "".join(line + "\n" for line in lines if _valid(line))


def step(name, item=None):
    entry = _ACTIVE.get()
    if entry is None:
        return
    base, key, component, action = entry
    values = item if isinstance(item, dict) else {}
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    fields = [values.get(k) or "-" for k in ("version", "sha256", "commit")]
    if not all(isinstance(s, str) and len(s) <= 64 for s in fields):
        return
    row = " ".join((stamp, key, component, action, name, *fields))
    if not _valid(row):
        return
    try:
        with _file(base, True) as stream:
            data = (row + "\n").encode("ascii")
            pos = stream.seek(0, os.SEEK_END)
            if pos + len(data) > LIMIT:
                stream.seek(pos - LIMIT // 2)
                tail = stream.read(LIMIT // 2).partition(b"\n")[2]
                stream.seek(0)
                stream.write(tail)
                stream.truncate()
            stream.write(data)
            stream.flush()
    except (OSError, ValueError):
        # A diagnostic write must never change the outcome of an upgrade or its rollback.
        pass


@contextmanager
def operation(base, component, action):
    if action not in ACTIONS.get(component, ()):
        yield
        return
    token = _ACTIVE.set((base, secrets.token_hex(6), component, action))
    try:
        step("begin")
        yield
    except BaseException as exc:
        step("interrupted" if isinstance(exc, (KeyboardInterrupt, SystemExit)) else
             "busy" if isinstance(exc, BlockingIOError) else
             "io-error" if isinstance(exc, OSError) else "rejected" if isinstance(exc, ValueError) else "failed")
        raise
    else:
        step("ok")
    finally:
        _ACTIVE.reset(token)
