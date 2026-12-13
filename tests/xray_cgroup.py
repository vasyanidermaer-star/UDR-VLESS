"""Two real Xray TUN processes under a transient systemd unit, without a WAN."""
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
    process = subprocess.Popen([*argv[:2], __file__, str(worker.BINARY), str(path)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        until = time.monotonic() + 10
        while not Path("/sys/class/net", name, "flags").exists():
            assert process.poll() is None and time.monotonic() < until, "Xray TUN did not appear"
            time.sleep(.05)
        usage = worker.usage(name, process.pid)
        assert usage["memory_limit_bytes"] == 192 * worker.MIB
        assert 0 < usage["memory_current_bytes"] < 192 * worker.MIB and usage["oom_kills"] == 0
        assert Path("/proc", str(process.pid), "exe").samefile(worker.BINARY)
        return process
    except BaseException:
        stop(process)
        raise


def stop(process):
    process.terminate()
    process.wait(timeout=5)


def verify():
    assert not Path("/proc/self/ns/net").samefile("/proc/1/ns/net"), "use PrivateNetwork=yes"
    # UniFi kernels create several inactive VTI/tunnel devices in every new netns.
    assert not Path("/proc/net/route").read_text().splitlines()[1:]
    assert all(not int(Path("/sys/class/net", name, "flags").read_text(), 16) & 1
               for _, name in socket.if_nameindex() if name != "lo")
    assert not any(Path("/sys/class/net", name).exists() for name in ("vlmain", "vlbackup"))
    with tempfile.TemporaryDirectory() as work:
        main = start("vlmain", Path(work))
        try:
            for _ in range(2):
                backup = start("vlbackup", Path(work))
                try:
                    assert not worker.usage("vlbackup", main.pid)
                    assert not worker.usage("vlmain", backup.pid)
                    assert worker._member("self", "supervisor")
                finally:
                    stop(backup)
                assert main.poll() is None and worker.usage("vlmain", main.pid)["oom_kills"] == 0
        finally:
            stop(main)
    print("Two isolated Xray TUNs with VLESS, independent 192 MiB limits and standby restart verified.")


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
