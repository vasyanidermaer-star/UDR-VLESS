"""Short-lived, per-monitor-pass netfilter snapshots and scoped table transactions."""
from contextlib import contextmanager
from contextvars import ContextVar
from functools import lru_cache
import fcntl
import os
import re
import shlex
import shutil
import subprocess
import time

TOOLS = ("iptables", "ip6tables")
TABLES = ("filter", "mangle", "nat")
IPV4_TUPLE = re.compile(r"\bsrc=([0-9.]+) dst=([0-9.]+) sport=([0-9]{1,5}) dport=([0-9]{1,5})\b")
_views = ContextVar("netfilter_views", default=None)


def installing(base):
    """True only while the installer owns both installation and settings locks."""
    for name in ("install.lock", ".config.lock"):
        try:
            with (base / name).open("rb") as lock:
                fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            return False
        except BlockingIOError:
            continue
        except OSError:
            return False
    return True


@contextmanager
def snapshots():
    """Never share a read with the next probe, a controller request or another thread."""
    token = _views.set({})
    try:
        yield
    finally:
        _views.reset(token)


def _parse(data):
    tables = {}
    pending = None
    for line in data.splitlines():
        if line.startswith("*"):
            if pending is not None:
                raise RuntimeError("Неполный снимок сетевых правил.")
            pending = line[1:]
            rows = []
        elif line == "COMMIT" and pending:
            if pending in TABLES:
                if pending in tables:
                    raise RuntimeError("Повторная таблица в снимке сетевых правил.")
                tables[pending] = tuple(rows)
            pending = None
        elif pending in TABLES:
            if line.startswith(":"):
                fields = line[1:].split()
                if len(fields) >= 2 and fields[1] == "-":
                    rows.append("-N " + fields[0])
            elif line.startswith("-A "):
                rows.append(line)
    if pending is not None:
        raise RuntimeError("Неполный снимок сетевых правил.")
    return tables


@lru_cache(maxsize=256)
def _tokens(line):
    return tuple(shlex.split(line))


def split_rule(line):
    """Reuse only parsing of identical short controller rules.

    Each reader still obtains its own table snapshot and verifies ordering,
    generation and targets. Never cache a rule's existence or guard result.
    """
    if len(line) <= 512 and "udr-vless" in line:
        return list(_tokens(line))
    return shlex.split(line)


def read(run, tool, table, chain=None):
    """Match the -N/-A subset of iptables -S. An unloaded table needs a direct read."""
    views = _views.get()
    if views is not None and tool in TOOLS and table in TABLES:
        cached = views.get(tool)
        if cached is None or time.monotonic() - cached[0] > 1.5:
            command = tool + "-save"
            tables = _parse(run(command)) if shutil.which(command) else {}
            views[tool] = cached = time.monotonic(), tables
        rows = cached[1].get(table)
        if rows is not None:
            prefix = "-A " + chain + " " if chain else ""
            return "\n".join(row for row in rows if row.startswith(prefix))
    return run(tool, "-w", "3", "-t", table, "-S", *((chain,) if chain else ()))


UNREACHABLE = {"iptables": "icmp-port-unreachable", "ip6tables": "icmp6-port-unreachable"}


@lru_cache(maxsize=2)
def can_reject(tool):
    """Check optional REJECT support once per family and process, without a commit."""
    target = UNREACHABLE[tool]
    payload = "*filter\n-A FORWARD -p udp -m udp --dport 443 -j REJECT --reject-with %s\nCOMMIT\n" % target
    try:
        proc = subprocess.run([tool + "-restore", "-w", "2", "--test", "--noflush"],
                              input=payload, text=True, capture_output=True, timeout=4)
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


def _safe_command(line):
    if not isinstance(line, str) or any(c in line for c in "\x00\r\n"):
        return False
    if line.startswith(("-F ", "-X ", "-N ")):
        # Routing, router policy, accounting and installation-private WAN chains only.
        return bool(re.fullmatch(r"-(?:F|X|N) UV(?:R[46][A-Z]|S4[MDGF]|T[0-9a-f]{12}|W[IF][0-9a-f]{12})", line))
    return line.startswith(("-A ", "-I ", "-D "))


def commit(tool, table, lines):
    """One COMMIT. Never recreate the surrounding UniFi table or retry piecemeal."""
    if (tool not in TOOLS or table not in TABLES or not lines
            or not all(_safe_command(row) for row in lines)):
        raise RuntimeError("Недопустимый набор правил.")
    views = _views.get()
    if views is not None:
        views.pop(tool, None)
    executable = tool + "-restore"
    payload = "*" + table + "\n" + "\n".join(lines) + "\nCOMMIT\n"
    try:
        proc = subprocess.run([executable, "-w", "5", "--noflush"], input=payload, text=True,
                              capture_output=True, timeout=12, env={**os.environ, "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError("Не удалось атомарно обновить " + tool + " " + table) from None
    if proc.returncode:
        raise RuntimeError(executable + ": " + proc.stderr.strip()[:200])
