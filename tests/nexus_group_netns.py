"""N3 integration against the project's real Nexus test gateway in an empty namespace."""

import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

from connections_netns import ip, topology, verify_bridge
from nexus_netns import HOST, TARGET, fixture

from vless import adapters, config, monitor, nexus
from vless import connection_engine as engine
from vless import connections as db


def exercise(base):
    runtime = base / "runtime"
    runtime.mkdir(mode=0o700)
    client = nexus.bundled(base)
    client.parent.mkdir(mode=0o700, parents=True)
    for path in (client, engine.binary(base)):
        shutil.copy2(Path("vless") / path.name, path)
    shutil.copy2("SHA256SUMS", base / "app")
    ip("addr", "add", HOST + "/32", "dev", "lo")
    ip("addr", "add", "1.1.1.1/32", "dev", "lo")
    with fixture(base, "h3") as lab, patch.object(monitor, "BASE", base):
        spec = dict(protocol="nexus", bundle=lab["bundle"])
        cfg = dict(rail="wgclt2", wan="lo", main=nexus.encode(spec), single=True)
        config.save(base / "config.json", cfg)
        tun = monitor.Tunnel("vlmain", runtime, config.TUN_IP["vlmain"])
        try:
            assert tun.ensure(config.render(cfg, [HOST])["vlmain"])
            # Translate the synthetic public destination solely inside this
            # disposable netns to the reserved address of the gateway fixture.
            dest = "11.11.11.9"
            for addr in [dest, TARGET]:
                ip("route", "add", addr + "/32", "dev", tun.name, "src", tun.address)
            subprocess.run(
                [
                    "iptables",
                    "-t",
                    "nat",
                    "-A",
                    "OUTPUT",
                    "-o",
                    tun.name,
                    "-d",
                    dest,
                    "-j",
                    "DNAT",
                    "--to-destination",
                    TARGET,
                ],
                check=True,
            )
            data = dict(
                active=tun.name,
                stamp=time.monotonic(),
                kill_switch=True,
                pbr_ok=True,
                generation=(base / "config.json").stat().st_mtime_ns,
            )
            config.save(runtime / "state.json", data)
            item = dict(adapters.nexus_json(spec), id="one")
            group = dict(bridge=engine.ephemeral(), ports=[], interval=0, dns=db.DEFAULT_DNS)
            assert engine._nexus_device(item, base, runtime) == tun.name
            worker = engine.Worker(base, runtime, item, group, "lo")
            try:
                for udp in (False, True):
                    verify_bridge(group["bridge"], udp, dest, lab["udp" if udp else "tcp"])
                print("PASS Nexus v1 group SOCKS5 authentication, TCP and UDP via actual H3 CONNECT-IP")
                for bad in (
                    dict(connection_group="recursive"),
                    dict(active=None),
                    dict(kill_switch=False),
                    dict(pbr_ok=False),
                    dict(stamp=time.monotonic() - 60),
                ):
                    config.save(runtime / "state.json", dict(data, **bad))
                    try:
                        engine._nexus_device(item, base, runtime)
                    except ValueError:
                        continue
                    raise AssertionError("incorrect Nexus ownership")
                print("PASS reject inactive, recursive, unguarded and stale Nexus routes")
            finally:
                worker.close()
        finally:
            tun.close()


if __name__ == "__main__":
    topology()
    if os.path.samefile("/proc/self/ns/mnt", "/proc/1/ns/mnt"):
        raise SystemExit("use a separate mount namespace")
    with tempfile.TemporaryDirectory() as tmp:
        exercise(Path(tmp))
