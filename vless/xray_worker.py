"""Enter a private delegated memory cgroup before exec, without preexec_fn.

Only the systemd monitor enters the supervisor group. On older UniFi builds,
manual runs and non-delegated test services retain the direct Xray launch.
Keep this entry point small. Every client starts a fresh interpreter on ARM.
"""

import os
import sys
from os.path import join


ROOT = "/sys/fs/cgroup"
PROC = "/proc"
UNIT = "system.slice/udr-vless.service"
BINARY = "/data/udr-vless/xray"
NEXUS = {"/data/udr-vless/app/vless/nexus-" + arch for arch in ("arm64", "amd64")}
NEXUS.update("/data/udr-vless/nexus-module/" + slot + "/nexus-" + arch
             for slot in ("a", "b") for arch in ("arm64", "amd64"))
MIB = 1024 * 1024
_RESERVES = tuple("e" + str(i) for i in range(1, 7))
_DEVICES = {"vlmain", "vlbackup", *("vlex" + str(i) for i in range(1, 7))}
_DEVICES.update("vlr" + str(i) + role for i in range(1, 9) for role in ("m", "b", *_RESERVES))


def _limit():
    value = os.environ.get("UDR_XRAY_MEMORY_MIB", "0")
    if len(value) > 4 or not value.isascii() or not value.isdigit():
        return None
    size = int(value)
    return size * MIB if 192 <= size <= 4096 else None


def _read(path):
    with open(path, encoding="ascii") as f:
        return f.read()


def _write(path, value):
    # Only existing kernel control files can be updated.
    fd = os.open(path, os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(value)


def _member(pid, group):
    return _read(join(PROC, str(pid), "cgroup")).strip() == "0::/" + UNIT + "/" + group


def _group(name):
    if name not in _DEVICES:
        raise ValueError("Invalid channel")
    return "xray-" + name


def command(binary, path):
    direct = [str(binary), "run", "-c", str(path)]
    if (str(binary) != str(BINARY) and str(binary) not in NEXUS) or not _limit():
        return direct
    try:
        if _member("self", "supervisor"):
            extra = [str(binary)] if str(binary) in NEXUS else []
            return [sys.executable, "-ISB", os.path.abspath(__file__), str(path), *extra]
    except OSError:
        pass
    return direct


def enter(name):
    limit = _limit()
    if not limit or not _member("self", "supervisor"):
        return False
    parent = join(ROOT, UNIT)
    group = _group(name)
    if "memory" not in _read(join(parent, "cgroup.controllers")).split():
        return False
    subtree = join(parent, "cgroup.subtree_control")
    if "memory" not in _read(subtree).split():
        _write(subtree, "+memory")
    child = join(parent, group)
    try:
        os.mkdir(child)
    except FileExistsError:
        pass
    members = join(child, "cgroup.procs")
    if os.path.islink(child) or not os.path.isdir(child) or _read(members).strip():
        return False
    cap = join(child, "memory.max")
    _write(cap, str(limit))
    if _read(cap).strip() != str(limit):
        return False
    # Zero always means the caller. Never move an arbitrary PID from a parent.
    _write(members, "0")
    return _member("self", group)


def usage(name, pid):
    group = _group(name)
    if not _member(pid, group):
        return {}
    child = join(ROOT, UNIT, group)
    limit = int(_read(join(child, "memory.max")))
    current = int(_read(join(child, "memory.current")))
    counters = dict(line.split() for line in _read(join(child, "memory.events")).splitlines())
    return dict(memory_limit_bytes=limit, memory_current_bytes=current,
                oom_kills=int(counters.get("oom_kill", "0")))


def run(path, binary=None):
    if binary is None:
        binary = BINARY
    elif binary not in NEXUS:
        raise ValueError("Invalid worker")
    try:
        enter(os.path.splitext(os.path.basename(path))[0])
    except (OSError, ValueError):
        # Cgroup support is optional. Only report limits verified from procfs.
        pass
    os.execv(binary, [str(binary), "run", "-c", str(path)])


if __name__ == "__main__":
    run(*sys.argv[1:])
