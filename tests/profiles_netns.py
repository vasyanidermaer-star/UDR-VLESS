"""Exercise an additional profile with real Xray TUNs in a disposable netns."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vless import config, monitor, pbr, profiles

ROUTE = dict(rail="wgclt2", table=179, mark="0x21680000/0x3ffe0000", wan="wanlab")


def cmd(*args):
    return subprocess.check_output(args, text=True, timeout=8)


def worker(root):
    config.BASE = monitor.BASE = root
    config.RUN = monitor.RUN = root / "run"
    monitor.INTERVAL = 0.25
    # This namespace has no UniFi route-table aliases or network uplink.
    # Keep the actual firewall, route, Xray and tunnel lifecycle.
    pbr.detect = lambda _: ROUTE.copy()

    def probe(name):
        if name != "vlr1m":
            return 500
        if (root / "fail-main").exists():
            return None
        return 1400 if (root / "slow-main").exists() else 700

    monitor.probe = probe
    with profiles.worker_lock("1"):
        monitor.run("1")


def scenario():
    cmd("mount", "-t", "sysfs", "-o", "ro", "sysfs", "/sys")
    cmd("ip", "link", "set", "lo", "up")
    cmd("ip", "link", "add", ROUTE["wan"], "type", "dummy")
    cmd("ip", "link", "set", ROUTE["wan"], "up")
    cmd("ip", "-4", "addr", "add", "192.0.2.2/24", "dev", ROUTE["wan"])
    cmd("ip", "-4", "route", "add", "default", "via", "192.0.2.1", "dev", ROUTE["wan"])
    cmd("ip", "-4", "rule", "add", "priority", "1002", "fwmark", ROUTE["mark"], "lookup", "179")
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        (root / "xray").symlink_to(Path(os.environ["XRAY_BIN"]).resolve(strict=True))
        record = dict(ROUTE, enabled=True, recover=2, mtu=1400, latency_limit_ms=1000,
                      ips=["10.7.0.41", "10.7.0.42"])
        for role, address in zip(config.ROLES, record["ips"]):
            record[role] = ("vless://12345678-1234-1234-1234-123456789abc@" + address
                            + ":443?security=none&type=tcp")
        registry = root / profiles.REGISTRY
        config.save(registry, {"1": record})
        process = subprocess.Popen([sys.executable, "-B", __file__, "worker", str(root)])
        state = root / "run/profile-1/state.json"
        names, _ = profiles.layout("1")

        def wait_active(expected, reason=None):
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline and process.poll() is None:
                status = config.read(state, {})
                if status and status["active"] == expected:
                    if reason is not None:
                        assert status["history"][-1]["reason"] == reason, status["history"]
                    if expected is not None:
                        assert f"default dev {expected} " in cmd("ip", "-4", "route", "show", "table", "179")
                    return
                time.sleep(0.1)
            raise RuntimeError(f"No observable route to {expected!r}")

        try:
            wait_active(names[0])
            assert all((Path("/sys/class/net") / name).exists() for name in names)
            (root / "slow-main").touch()
            wait_active(names[1], "quality")
            (root / "slow-main").unlink()
            wait_active(names[0], "preferred")
            (root / "fail-main").touch()
            wait_active(names[1], "unavailable")
            record["enabled"] = False
            config.save(registry, {"1": record})
            wait_active(None)
            assert all(not (Path("/sys/class/net") / name).exists() for name in names)
            assert "blackhole default" in cmd("ip", "-4", "route", "show", "table", "179")
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=12)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        assert process.returncode == 0
    print("Two Xray TUNs verified quality failover, recovery, outage and fail-closed shutdown.")


if __name__ == "__main__":
    if sys.argv[1:] == ["scenario"]:
        scenario()
    elif len(sys.argv) == 3 and sys.argv[1] == "worker":
        worker(Path(sys.argv[2]))
    else:
        subprocess.run(["unshare", "--mount", "--net", "--propagation", "private",
                        sys.executable, "-B", __file__, "scenario"],
                       check=True, timeout=50)
