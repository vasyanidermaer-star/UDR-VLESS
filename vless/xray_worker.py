"""Enter a private delegated memory cgroup before exec, without preexec_fn.

Only the systemd monitor enters the supervisor group. On older UniFi builds,
manual runs and non-delegated test services retain the direct Xray launch.
"""

import os
import re
import sys
from pathlib import Path


ROOT = Path("/sys/fs/cgroup")
PROC = Path("/proc")
UNIT = "system.slice/udr-vless.service"
BINARY = Path("/data/udr-vless/xray")
MIB = 1024 * 1024


def _limit():
    value = os.environ.get("UDR_XRAY_MEMORY_MIB", "0")
    if not re.fullmatch(r"[0-9]{1,4}", value):
        return None
    size = int(value)
    return size * MIB if 192 <= size <= 4096 else None


def _member(pid, group):
    return (PROC / str(pid) / "cgroup").read_text().strip() == "0::/" + UNIT + "/" + group


def _group(name):
    if not re.fullmatch(r"vl(?:main|backup|ex[1-6]|r[1-8](?:[mb]|e[1-6]))", name):
        raise ValueError("Invalid channel")
    return "xray-" + name


def command(binary, path):
    direct = [str(binary), "run", "-c", str(path)]
    if binary != BINARY or not _limit():
        return direct
    try:
        if _member("self", "supervisor"):
            return [sys.executable, "-IB", str(Path(__file__).absolute()), str(path)]
    except OSError:
        pass
    return direct


def enter(name):
    limit = _limit()
    if not limit or not _member("self", "supervisor"):
        return False
    parent = ROOT / UNIT
    group = _group(name)
    if "memory" not in (parent / "cgroup.controllers").read_text().split():
        return False
    subtree = parent / "cgroup.subtree_control"
    if "memory" not in subtree.read_text().split():
        subtree.write_text("+memory")
    child = parent / group
    child.mkdir(exist_ok=True)
    members = child / "cgroup.procs"
    if child.is_symlink() or members.read_text().strip():
        return False
    cap = child / "memory.max"
    cap.write_text(str(limit))
    if cap.read_text().strip() != str(limit):
        return False
    # Zero always means the caller. Never move an arbitrary PID from a parent.
    members.write_text("0")
    return _member("self", group)


def usage(name, pid):
    group = _group(name)
    if not _member(pid, group):
        return {}
    child = ROOT / UNIT / group
    limit = int((child / "memory.max").read_text())
    current = int((child / "memory.current").read_text())
    counters = dict(line.split() for line in (child / "memory.events").read_text().splitlines())
    return dict(memory_limit_bytes=limit, memory_current_bytes=current,
                oom_kills=int(counters.get("oom_kill", "0")))


def run(path):
    try:
        enter(path.stem)
    except (OSError, ValueError):
        # Cgroup support is optional. Only report limits verified from procfs.
        pass
    os.execv(BINARY, [str(BINARY), "run", "-c", str(path)])


if __name__ == "__main__":
    run(Path(sys.argv[1]))
