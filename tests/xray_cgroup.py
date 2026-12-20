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


def config(name):
    server = links.parse_vless("vless://11111111-2222-3333-4444-555555555555@a.test:443?security=tls")
    return links.xray_conf(name, server, "192.0.2.1", 1400, "lo")


def client_command(path, command=worker.command):
    argv = command(worker.BINARY, path)
    assert Path(argv[2]).name == "xray_worker.py"
    # Use the original worker command even when a test delays the launcher.
    # Inject only the disposable unit name and pinned test binary in the child.
    return [*argv[:2], __file__, str(worker.BINARY), str(path)]


def start(name, root):
    path = root / (name + ".json")
    path.write_text(json.dumps(config(name)))
    return subprocess.Popen(client_command(path), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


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


def delayed_start(root):
    """The same delayed Xray may start cold, but must not block a healthy peer."""
    import threading
    from unittest.mock import patch
    from vless import monitor

    configured = threading.Event()
    main, backup = [monitor.Tunnel(n, root, startup_done=configured) for n in (monitor.MAIN, monitor.BACKUP)]
    try:
        # Keep the real process, cgroup, TUN and link configuration. Only
        # delay the test executable before entering the worker.
        with patch.object(worker, "command", lambda _, path: [*client_command(path), "delay"]):
            main.ensure(config(main.name))
            assert configured.is_set() and main.actual_mtu() == 1400
            active = main.child
            verify_clients({main.name: active})
            try:
                backup.ensure(config(backup.name))
            except RuntimeError as err:
                assert "Нет интерфейса" in str(err)
            else:
                raise AssertionError("Cold timeout extended to a standby restart")
            assert backup.child is None and not backup.dev.exists()
            assert not (root / (backup.name + ".json")).exists()
        with patch.object(worker, "command", lambda _, path: client_command(path)):
            backup.ensure(config(backup.name))
        assert main.child is active and active.poll() is None
        verify_clients({main.name: active, backup.name: backup.child})
    finally:
        backup.close()
        main.close()
    assert not main.dev.exists() and not backup.dev.exists()
    print("Delayed cold TUN, bounded standby wait and clean retry verified.")


def overlapping_start(root):
    """The slow first process may continue without blocking its faster sibling."""
    import threading
    from unittest.mock import patch
    from vless import monitor

    configured, launching = threading.Event(), threading.Event()
    main, backup = [monitor.Tunnel(n, root, startup_done=configured) for n in (monitor.MAIN, monitor.BACKUP)]
    cfg = config(backup.name)

    def launch(_, path):
        if path.stem == backup.name:
            launching.set()
            return [*client_command(path), "delay"]
        return client_command(path)

    try:
        # The unit has no network. Stand in only for the HTTPS request,
        # retaining the real worker, delegated cgroup, TUN and link setup.
        with patch.object(worker, "command", side_effect=launch) as command, \
                patch.object(monitor, "timed_probe", return_value=(None, ["tcp_connect"], 15)) as probe:
            with monitor.ThreadPoolExecutor(max_workers=1) as pool:
                slow = pool.submit(backup.measure, cfg)
                assert launching.wait(3)
                main.ensure(config(main.name))
                assert configured.is_set() and slow.result(timeout=10) is None
            probe.assert_not_called()
            assert backup.child is None and backup.actual_mtu() is None
            process = backup._opening[0]
            verify_clients({main.name: main.child, backup.name: process})
            assert backup.measure(cfg) == (None, ["tcp_connect"], 15)
            assert backup.child is process and backup.actual_mtu() == 1400
            probe.assert_called_once_with(backup.name)
            assert command.call_count == 2
    finally:
        backup.close()
        main.close()
    assert not main.dev.exists() and not backup.dev.exists()
    print("Delayed concurrent cold launch resumed with the original Xray PID.")


def failed_first_attempt(root):
    """Retry a never-configured standby after its peer is already in service."""
    import threading
    from unittest.mock import patch
    from vless import monitor

    configured = threading.Event()
    main, backup = [monitor.Tunnel(n, root, startup_done=configured) for n in (monitor.MAIN, monitor.BACKUP)]
    tunnels = {t.name: t for t in (main, backup)}
    configs = {n: config(n) for n in tunnels}
    windows = {n: monitor.ProbeWindow() for n in tunnels}
    startup = monitor.ColdStart(configs)
    attempts = 0

    def launch(_, path):
        nonlocal attempts
        if path.stem == backup.name:
            attempts += 1
            if attempts == 1:
                return [sys.executable, "-ISB", "-c", "raise SystemExit(1)"]
            return [*client_command(path), "delay"]
        return client_command(path)

    try:
        # Simulate the HTTPS result and one failed launch. The replacement
        # uses the real worker, delegated cgroup and Xray binary.
        with patch.object(worker, "command", side_effect=launch), \
                patch.object(monitor, "timed_probe", return_value=(42, [], 48)), \
                monitor.ThreadPoolExecutor(max_workers=2) as pool:
            def cycle(active=None):
                return monitor.measure_pair(pool, tunnels, configs, windows, active, time.monotonic(),
                                            startup=startup)

            latency, failures, measured = cycle()
            assert measured == set(tunnels) and latency[main.name] == 42
            assert failures[backup.name] == ["tunnel_setup"] and set(startup.pending) == {backup.name}
            active = main.child
            assert active and configured.is_set()
            latency, _, measured = cycle(main.name)
            assert measured == {main.name} and latency[main.name] == 42
            assert backup.opening and not backup.child and windows[backup.name].failed == 1
            starting = backup._opening[0]
            verify_clients({main.name: active, backup.name: starting})
            assert cycle(main.name)[2] == set(tunnels) and not startup.pending
            assert not windows[backup.name].failed and not backup.opening and attempts == 2
            assert main.child is active and backup.child is starting
    finally:
        backup.close()
        main.close()
    assert not main.dev.exists() and not backup.dev.exists()
    print("Failed initial standby retried once. Slow replacement kept both Xray PIDs.")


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
        delayed_start(Path(work))
        overlapping_start(Path(work))
        failed_first_attempt(Path(work))
    print("Four parallel Xray TUNs with VLESS, independent 192 MiB limits and standby restart verified.")


if __name__ == "__main__":
    membership = Path("/proc/self/cgroup").read_text().strip()
    match = re.fullmatch(r"0::/(system.slice/udr-vless-cgroup-test-[0-9]+\.service)/supervisor", membership)
    if not match:
        raise SystemExit("A private delegated test unit is required")
    worker.UNIT = match.group(1)
    worker.BINARY = Path(sys.argv[1]).resolve(strict=True)
    if len(sys.argv) in (3, 4):
        if len(sys.argv) == 4:
            assert sys.argv[3] == "delay"
            time.sleep(7)
        worker.run(Path(sys.argv[2]))
    else:
        verify()
