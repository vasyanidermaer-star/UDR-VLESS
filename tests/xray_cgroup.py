"""Four real Xray TUN processes under a transient systemd unit, without a WAN."""
import json
import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vless import links, xray_worker as worker  # noqa: E402


def start(name, root):
    server = links.parse_vless("vless://11111111-2222-3333-4444-555555555555@a.test:443?security=tls")
    path = root / (name + ".json")
    path.write_text(json.dumps(links.xray_conf(name, server, "192.0.2.1", 1400, "lo")))
    argv = worker.command(worker.BINARY, path)
    assert Path(argv[2]).name == "xray_worker.py"
    # Inject only the disposable unit name and pinned test binary in the child.
    return subprocess.Popen([*argv[:2], __file__, str(worker.BINARY), str(path)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def verify_clients(clients):
    until = time.monotonic() + 10
    for name, process in clients.items():
        while not Path("/sys/class/net", name, "flags").exists():
            assert process.poll() is None and time.monotonic() < until, "Xray TUN did not appear"
            time.sleep(.05)
        usage = worker.usage(name, process.pid)
        assert usage["memory_limit_bytes"] == 192 * worker.MIB
        assert 0 < usage["memory_current_bytes"] < 192 * worker.MIB and usage["oom_kills"] == 0
        assert Path("/proc", str(process.pid), "exe").samefile(worker.BINARY)
        assert all(not worker.usage(n, process.pid) for n in clients if n != name)
    assert worker._member("self", "supervisor")


def stop(process):
    process.terminate()
    process.wait(timeout=5)


def verify():
    assert not Path("/proc/self/ns/net").samefile("/proc/1/ns/net"), "use PrivateNetwork=yes"
    # UniFi kernels create several inactive VTI/tunnel devices in every new netns.
    assert not Path("/proc/net/route").read_text().splitlines()[1:]
    assert all(not int(Path("/sys/class/net", name, "flags").read_text(), 16) & 1
               for _, name in socket.if_nameindex() if name != "lo")
    names = ("vlmain", "vlbackup", "vlr1m", "vlr1b")
    assert not any(Path("/sys/class/net", name).exists() for name in names)
    with tempfile.TemporaryDirectory() as work:
        clients = {}
        try:
            # Start both profiles together, including the first time the
            # supervisor needs to delegate the memory controller.
            for name in names:
                clients[name] = start(name, Path(work))
            verify_clients(clients)
            stop(clients["vlbackup"])
            clients["vlbackup"] = start("vlbackup", Path(work))
            verify_clients(clients)
        finally:
            for proc in clients.values():
                if proc.poll() is None:
                    stop(proc)
    print("Four parallel Xray TUNs with VLESS, independent 192 MiB limits and standby restart verified.")


if __name__ == "__main__":
    membership = Path("/proc/self/cgroup").read_text().strip()
    match = re.fullmatch(r"0::/(system.slice/udr-vless-cgroup-test-[0-9]+\.service)/supervisor", membership)
    if not match:
        raise SystemExit("A private delegated test unit is required")
    worker.UNIT = match.group(1)
    worker.BINARY = Path(sys.argv[1]).resolve(strict=True)
    if len(sys.argv) == 3:
        worker.run(Path(sys.argv[2]))
    else:
        verify()
