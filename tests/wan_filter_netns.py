"""Send synthetic packets only between three disposable namespaces. No default route to the host."""
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vless import config, netfilter, pbr, selftest, wan_filter, wan_guard, wan_policy

cmd = pbr._run
WAN = "192.0.2.1"
ALLOWED = "192.0.2.3"
EDGE = "192.0.2.2"
SERVER = "198.51.100.2"


def peer(ns, dev, address, edge, subnet):
    cmd("ip", "netns", "add", ns)
    cmd("ip", "link", "add", dev, "type", "veth", "peer", "name", dev + "p")
    cmd("ip", "link", "set", dev + "p", "netns", ns)
    cmd("ip", "addr", "add", address + "/24", "dev", dev)
    cmd("ip", "link", "set", dev, "up")
    prefix = ("ip", "netns", "exec", ns, "ip")
    cmd(*prefix, "addr", "add", edge + "/24", "dev", dev + "p")
    cmd(*prefix, "link", "set", dev + "p", "up")
    cmd(*prefix, "route", "add", subnet, "via", address)


def probe(port, source=EDGE, ok=True):
    code = ("import socket,sys; s=socket.socket(); s.settimeout(.4);"
            "s.bind((sys.argv[1],0)); print(s.connect_ex((sys.argv[2],int(sys.argv[3]))))")
    rc = int(cmd("ip", "netns", "exec", "uv-edge", sys.executable, "-B", "-c", code, source, WAN, str(port)))
    assert (rc == 0) == ok, (port, source, rc, ok)


def tests(base, runtime, rate_supported):
    cfg = dict(rail="wgclt1", table=178, mark="0x21640000/0x3ffe0000", wan="wanlab", ips=["192.0.2.9"])
    config.save(base / "config.json", cfg)
    cmd("iptables", "-N", "UBIOS_WAN_LOCAL_USER")
    cmd("iptables", "-A", "UBIOS_WAN_LOCAL_USER", "-p", "tcp", "--dport", "12002", "-j", "ACCEPT")
    cmd("iptables", "-A", "FORWARD", "-m", "comment", "--comment", "other-admin", "-j", "RETURN")
    cmd("ipset", "create", "labports", "bitmap:port", "range", "1-65535")
    cmd("ipset", "add", "labports", "12005")
    cmd("iptables", "-A", "UBIOS_WAN_LOCAL_USER", "-p", "tcp", "-m", "set", "--match-set", "labports",
        "dst", "-j", "ACCEPT")
    for port in ("12003", "12004"):
        cmd("iptables", "-t", "nat", "-A", "PREROUTING", "-i", "wanlab", "-p", "tcp",
            "--dport", port, "-j", "DNAT", "--to-destination", SERVER + ":23001")
    original = pbr.rule_snapshot("iptables", "filter")
    probe(12003)
    probe(12001)
    initial = dict(wan_policy.DEFAULTS, closed=[12001, 12002, 12003, 12004, 12005, 12006], allow=[ALLOWED], closed_hours=720)
    assert wan_policy.preview(base, initial)["closed"] == [12006]
    assert pbr.rule_snapshot("iptables", "filter") == original
    wan_guard.change(base, runtime, initial)
    item = wan_policy.settings(base)
    fw = wan_filter.Firewall(item["owner"])
    print("Selected closed TCP ports after checking listeners, rules, port sets and DNAT.", flush=True)
    names = ("vlmain", "vlbackup")
    for active in (names[0], names[1], None):
        pbr._firewall(cfg, active, tunnels=names)
        checks = selftest._firewall_checks(cfg, active, names, selftest._firewall_snapshot())
        assert all(checks.values()), checks
        with patch.object(netfilter, "commit") as writes:
            pbr._firewall(cfg, active, tunnels=names)
            wan_guard.tick(base, runtime, {})
            assert not writes.called, writes.call_args_list
    print("Both guard hooks coexist with PBR failover without rewrites.", flush=True)
    probe(12006, ALLOWED, ok=False)
    assert not wan_guard.bans(base)
    probe(12006, ok=False)
    probe(12003, ok=False)
    probe(12001, ok=False)
    probe(12001, ALLOWED)
    view = wan_guard.summary(base, runtime)
    assert view["total"] == 1 and "ip" not in view["bans"][0]
    assert wan_guard.bans(base)[0]["ip"] == EDGE
    assert 719 * 3600 < wan_guard.bans(base)[0]["seconds"] <= 720 * 3600
    assert 0 < wan_filter._save(fw.sets["closed"])[EDGE]["seconds"] <= wan_filter.MAX_TIMEOUT
    assert EDGE in wan_filter._save(fw.extension)
    # Advance both timeouts in the namespace into the final renewal window.
    pbr._run("ipset", "add", fw.extension, EDGE, "timeout", "3600", "-exist")
    pbr._run("ipset", "add", fw.sets["closed"], EDGE, "timeout", "1800", "-exist")
    wan_guard.tick(base, runtime, {})
    assert wan_filter.TAIL < wan_filter._save(fw.sets["closed"])[EDGE]["seconds"] <= wan_filter.TAIL + 3600
    assert EDGE not in wan_filter._save(fw.extension)
    pbr._run("ipset", "add", fw.extension, EDGE, "timeout", "3600", "-exist")
    fields = dict(id=view["bans"][0]["id"], confirm=True)
    assert wan_guard.unban(base, fields=fields) == {"released": 1}
    assert EDGE not in wan_filter._save(fw.extension)
    probe(12003)
    probe(12001)
    probe(12006, ok=False)
    with patch.object(wan_policy, "peers", return_value=[EDGE]):
        wan_guard.tick(base, runtime, {})
    assert not wan_guard.bans(base)
    probe(12001)
    cmd("ipset", "del", fw.peer, EDGE)
    print("Timed set, source exemption, private unban and active VPN peer exemption verified.", flush=True)

    # Real verified ipset containing synthetic CIDRs, no DNS or download.
    geo = wan_policy._checked(["de"], ["11.0.%d.0/24" % i for i in range(52)], int(time.time()))
    wan_policy.store_geo(base, geo)
    zone = dict(wan_policy.BASE, countries=["de"], ports=[12001, 12003], allow=[ALLOWED])
    wan_guard.change(base, runtime, zone)
    probe(12001, ok=False)
    probe(12003, ok=False)
    probe(12004)
    probe(12003, ALLOWED)
    assert wan_guard.summary(base, runtime)["geo_count"] == 52
    cmd("ip", "netns", "exec", "uv-edge", "ip", "addr", "add", "11.0.1.1/32", "dev", "wanlabp")
    cmd("ip", "route", "add", "11.0.1.1/32", "via", EDGE)
    cmd("ip", "netns", "exec", "uv-site", "ip", "route", "add", "11.0.1.1/32", "via", "198.51.100.1")
    probe(12003, "11.0.1.1")
    probe(12001, "11.0.1.1")
    print("Country allowlist and original external port across DNAT verified.", flush=True)

    # Recreate an erased jump after a synthetic UniFi reconfiguration.
    cmd("iptables", "-D", "FORWARD", "1")
    wan_guard.tick(base, runtime, {})
    probe(12003, ok=False)
    original_commit = netfilter.commit
    attempts = []

    def fail_once(tool, table, ops):
        if not attempts:
            attempts.append(True)
            ops = ops + ["-D INPUT -m comment --comment noSuchRule -j DROP"]
        return original_commit(tool, table, ops)

    with patch.object(netfilter, "commit", side_effect=fail_once):
        try:
            wan_guard.change(base, runtime, initial)
        except RuntimeError:
            pass
        else:
            raise AssertionError("a failed transaction must leave the former policy active")
    assert attempts and wan_policy.settings(base)["policy"] == wan_policy.validate(zone)
    probe(12003, ok=False)
    if rate_supported:
        counter = dict(wan_policy.DEFAULTS, rate=3, skip=[12004], rate_hours=168)
        wan_guard.change(base, runtime, counter)
        for _ in range(4):
            probe(12004)
        probe(12003)
        probe(12003)
        probe(12003, ok=False)
        assert wan_guard.bans(base)[0]["kind"] == "rate"
        assert 167 * 3600 < wan_guard.bans(base)[0]["seconds"] <= 168 * 3600
        probe(12001)  # rate only applies to forwarded traffic
        wan_guard.unban(base, ip=EDGE)
        probe(12003)
        # Leaving country mode retired its local file. Seed the isolated
        # fixture again, never try to fetch a list from outside the lab.
        assert wan_policy.load_geo(base, ["de"]) is None
        wan_policy.store_geo(base, geo)
        wan_guard.change(base, runtime, zone)
        probe(12003, ok=False)
        wan_guard.change(base, runtime, counter)
        print("TCP rate, bypass, unban, counter reset and replacement verified.", flush=True)
    wan_guard.cleanup(base, runtime)
    pbr._firewall(cfg, None, remove=True, tunnels=names)
    assert not fw._owned() and not wan_policy.settings(base)
    assert pbr.rule_snapshot("iptables", "filter") == original
    print("Recovery, rollback and cleanup preserved every original filter rule.", flush=True)


def scenario(rate_supported):
    assert os.environ["UV_PARENT_NET"] != os.readlink("/proc/self/ns/net")
    assert os.environ["UV_PARENT_MNT"] != os.readlink("/proc/self/ns/mnt")
    assert not cmd("ip", "-o", "link", "show", "up")
    assert not cmd("ip", "-4", "route") and not cmd("ip", "-6", "route")
    assert cmd("findmnt", "-no", "PROPAGATION", "/").strip() == "private"
    cmd("mount", "-t", "tmpfs", "-o", "mode=755,size=4m", "tmpfs", "/run")
    peer("uv-edge", "wanlab", WAN, EDGE, "198.51.100.0/24")
    peer("uv-site", "lanlab", "198.51.100.1", SERVER, "192.0.2.0/24")
    cmd("ip", "netns", "exec", "uv-edge", "ip", "addr", "add", ALLOWED + "/24", "dev", "wanlabp")
    cmd("sysctl", "-qw", "net.ipv4.ip_forward=1")
    code = ("import socket,time; s=socket.socket(); s.bind(('198.51.100.2',23001)); s.listen(128);"
            "print('ready',flush=True); time.sleep(120)")
    server = subprocess.Popen(["ip", "netns", "exec", "uv-site", sys.executable, "-B", "-c", code],
                              text=True, stdout=subprocess.PIPE)
    try:
        assert server.stdout.readline().strip() == "ready"
        with tempfile.TemporaryDirectory() as work, socket.socket() as sock:
            base = Path(work)
            runtime = base / "run"
            runtime.mkdir(mode=0o700)
            sock.bind((WAN, 12001))
            sock.listen(128)
            tests(base, runtime, rate_supported)
    finally:
        server.terminate()
        server.wait(timeout=5)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "scenario":
        scenario("--without-recent" not in sys.argv)
    else:
        env = dict(os.environ, UV_PARENT_NET=os.readlink("/proc/self/ns/net"),
                   UV_PARENT_MNT=os.readlink("/proc/self/ns/mnt"))
        subprocess.run(["unshare", "--net", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc",
                        "--propagation", "private", sys.executable, "-B", __file__, "scenario", *sys.argv[1:]],
                       check=True, timeout=100, env=env)
