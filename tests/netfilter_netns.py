"""Verify whole transactions in a clean network namespace. No external traffic."""
import fcntl
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vless import config, dns, dnswire, ipv6, netfilter, notify, pbr, reports, routing, selftest


def vpn_routes(cfg, base):
    """Exercise the same route status, checks and alert queue as the service. No delivery."""
    cfg = dict(cfg, main="local-fixture", single=True, ips=["192.0.2.5"],
               routing={"extra_subnets": "10.88.0.0/24\n10.89.0.0/24"})
    manager = routing.Manager(base, base)
    path = base / "config.json"
    config.save(path, cfg)
    notify.configure("ntfy", dict(url="https://notify.example/fixture", token="", wan=False,
                                  daily=False, weekly=False), base)
    version = path.stat().st_mtime_ns

    def observe(expected):
        manager.reconcile(cfg, "vlmain", [])
        status = manager.status()
        assert status["ready"] and not status["error"], status
        config.save(base / "state.json", dict(generation=version, stamp=time.monotonic(), routing=status))
        now = int(time.time())
        checks = reports.vpn_check(base, base)
        assert checks == {"vpn_subnets": expected}, (checks, status["missing"])
        config.save(base / reports.FILE, dict(day=now // reports.DAY, time=now, checks=checks, hours={}))
        notify.health(base, base, now)

    try:
        for index, name in enumerate(("tlprt0", "wgsrv0")):
            # An unattached persistent TUN has no carrier. Use a connected
            # pair so carrier loss and deletion of the route are independent.
            peer = "peer" + str(index)
            pbr._run("ip", "link", "add", name, "type", "veth", "peer", "name", peer)
            pbr._run("ip", "link", "set", peer, "up")
            pbr._run("ip", "link", "set", name, "up")
            pbr._run("ip", "addr", "add", f"10.{88+index}.0.1/24", "dev", name)
        observe(True)
        pbr._run("ip", "link", "set", "peer1", "down")
        observe(False)
        for action in ("del", "add"):
            pbr._run("ip", "addr", action, "10.89.0.1/24", "dev", "wgsrv0")
            observe(False)
        pbr._run("ip", "link", "set", "peer1", "up")
        observe(True)
        observe(True)
        jobs = config.read(base / notify.QUEUE)["jobs"]
        assert [j["event"]["level"] for j in jobs] == ["warning", "ok"], jobs
        assert "10.89." not in str(jobs) and "wgsrv0" not in str(jobs)
        print("Selected VPN subnet loss and recovery verified without delivery or private addresses.")
    finally:
        manager.cleanup()


def vision(cfg, names):
    link = "vless://12345678-1234-1234-1234-123456789abc@%s:443?security=tls&sni=example.com&flow=xtls-rprx-vision"
    selected = dict(cfg, main=link % "192.0.2.2", backup=(link % "192.0.2.3") + "-udp443")
    for tool in netfilter.TOOLS:
        original = pbr.rule_snapshot(tool, "filter", "FORWARD")
        assert netfilter.can_reject(tool), tool
        assert pbr.rule_snapshot(tool, "filter", "FORWARD") == original
    # Exercise an older updater's strict before/after comparison. Delay
    # acceleration while both locks are held. Keep both guards exact.
    with tempfile.TemporaryDirectory() as root:
        base = Path(root)
        assert not netfilter.installing(base)
        with (base / "install.lock").open("a") as outer, (base / ".config.lock").open("a") as inner:
            fcntl.flock(outer, fcntl.LOCK_EX)
            assert not netfilter.installing(base)
            fcntl.flock(inner, fcntl.LOCK_EX)
            pending = netfilter.installing(base)
            assert pending
            initial = pbr.startup_policy(selected, pending)
            binding = pbr.firewall_policy(initial, names[0], names)
            assert binding == cfg
            pbr._firewall(binding, names[0], tunnels=names, active6=names[0])
            checks = selftest._firewall_checks(cfg, names[0], names, selftest._firewall_snapshot(), active6=names[0])
            assert all(checks.values()), checks
        assert not netfilter.installing(base)
        assert pbr.startup_policy(selected, False) is selected
    for name in (names[0], names[1], names[0], None):
        binding = pbr.firewall_policy(selected, name, names)
        pbr._firewall(binding, name, tunnels=names, active6=name)
        snapshot = selftest._firewall_snapshot()
        for tool in netfilter.TOOLS:
            forwarded = snapshot[(tool, "filter", "FORWARD")]
            assert sum("REJECT" in rule for rule in forwarded) == int(name == names[0]), forwarded
            assert not any("REJECT" in line for line in pbr.rule_snapshot(tool, "filter", "OUTPUT").splitlines())
        checks = selftest._firewall_checks(binding, name, names, snapshot, active6=name)
        assert all(checks.values()), (checks, snapshot)
        with netfilter.snapshots(), patch.object(netfilter, "commit") as edits:
            pbr._firewall(binding, name, tunnels=names, active6=name)
            assert not edits.called, edits.call_args_list
    print("Vision UDP/443 rejection, flow switches and both firewall families verified.")


def handover(cfg, names):
    """Real FIB rejection, interruption after append and idempotent recovery."""
    original = pbr._run
    for name in names[:2]:
        original("ip", "link", "add", name, "type", "dummy")
        original("ip", "link", "set", name, "up")

    def change4(active, remove=False):
        pbr._routes(cfg, active, tunnels=names, remove=remove)

    def change6(active, remove=False):
        ipv6.routes(cfg, names, active, remove=remove)

    for family, change, read in (("-4", change4, pbr.inspect_defaults), ("-6", change6, ipv6.defaults)):
        first, next_dev, missing = names
        change(first)
        assert read(cfg, names) == (True, [first])
        try:
            change(missing)
        except RuntimeError as err:
            assert "append" in str(err), err
        else:
            raise AssertionError("A nonexistent interface was accepted")
        assert read(cfg, names) == (True, [first])

        def interrupted(*args):
            if args[:4] == ("ip", family, "route", "del"):
                raise InterruptedError()
            return original(*args)

        with patch.object(pbr, "_run", side_effect=interrupted):
            try:
                change(next_dev)
            except InterruptedError:
                pass
            else:
                raise AssertionError("Missing handover")
        block, devices = read(cfg, names)
        assert block and sorted(devices) == sorted(names[:2]), devices
        for target in (next_dev, first, next_dev, first):
            change(target)
            assert read(cfg, names) == (True, [target])
        change(None)
        assert read(cfg, names) == (True, [])
        change(None, remove=True)
        assert read(cfg, names) == (False, [])
    for name in names[:2]:
        original("ip", "link", "del", name)
    print("IPv4/IPv6 kept old TUN and blocking route on kernel rejection, recovered interrupted handover.")


def scenario(parent):
    assert parent != os.readlink("/proc/self/ns/net")
    assert not pbr._run("ip", "-o", "link", "show", "up")
    assert not pbr._run("ip", "-4", "route") and not pbr._run("ip", "-6", "route")
    cfg = dict(rail="wgclt1", table=178, mark="0x21640000/0x3ffe0000", wan="wanlab")
    names = ("vlmain", "vlbackup", "vlex1")
    key = ("iptables", "filter", "FORWARD")
    prefix = ("iptables", "-w", "3", "-t", "filter")
    pbr._run(*prefix, "-N", "TEST_UNIFI")
    pbr._run(*prefix, "-A", "FORWARD", "-m", "comment", "--comment", "other", "-j", "TEST_UNIFI")
    pbr._run(*prefix, "-A", "TEST_UNIFI", "-j", "RETURN")
    untouched = pbr.rule_snapshot(*key)
    handover(cfg, names)
    vision(cfg, names)
    pbr._firewall(cfg, names[0], tunnels=names)
    original = pbr.rule_snapshot(*key)
    # First insertion would succeed alone. An exact old rule disappeared.
    try:
        netfilter.commit("iptables", "filter", ["-I FORWARD 1 -m comment --comment new -j DROP",
                                               "-D FORWARD -m comment --comment missing -j DROP"])
    except RuntimeError:
        pass
    else:
        raise AssertionError("an invalid transaction should fail")
    assert pbr.rule_snapshot(*key) == original
    for active, scope in ((names[0], ""), (names[1], "192.168.3.15"), (None, "10.1.0.0/16")):
        d = dnswire.normalize(dict(router=True, intercept=True, block_dot=True, cloud=True,
                                   encrypted_ips="1.1.1.1 9.9.9.9", clients=scope))
        pbr._run("ipset", "create", dns._cloud_set(d), "hash:ip", "family", "inet", "-exist")
        rules = dns._specs(cfg, d, ["br2"], active, [])
        with netfilter.snapshots():
            pbr._firewall(cfg, active, tunnels=names)
            for item in dns.CHAINS:
                dns._sync(item, rules[item])
        assert all(selftest._firewall_checks(cfg, active, names, selftest._firewall_snapshot()).values())
        with netfilter.snapshots(), patch.object(netfilter, "commit") as edits:
            pbr._firewall(cfg, active, tunnels=names)
            for item in dns.CHAINS:
                dns._sync(item, rules[item])
            for edit in edits.call_args_list:
                print("Unexpected rewrite", edit.args, flush=True)
            assert not edits.called
        # Damage a DNS target, leave the generation label intact and verify repair.
        item = ("iptables", "mangle", "FORWARD")
        row = next(line for line in pbr.rule_snapshot(*item).splitlines()
                   if line.startswith("-A ") and dns.TAG in line)
        args = shlex.split(row)[2:]
        assert args[-1] == "DROP"
        pbr._run("iptables", "-w", "3", "-t", "mangle", "-R", "FORWARD", "1", *args[:-1], "ACCEPT")
        dns._sync(item, rules[item])
        after = [line for line in pbr.rule_snapshot(*item).splitlines() if dns.TAG in line]
        assert len(after) == len(rules[item]) and all(line.endswith("-j DROP") for line in after)
    # The last pass has no usable channel. The blackhole and both DROP
    # rules must still be present, including their order relative to UniFi.
    pbr._routes(cfg, None, tunnels=names)
    assert pbr.kill_switch(cfg, None, names) is True
    for tool in ("iptables", "ip6tables"):
        command = (tool, "-w", "3", "-t", "filter")
        row = next(line for line in pbr.rule_snapshot(tool, "filter", "FORWARD").splitlines()
                   if pbr.firewall_tag(cfg) in line and line.endswith("-j DROP"))
        args = shlex.split(row)[2:]
        pbr._run(*command, "-R", "FORWARD", "1", *args[:-1], "ACCEPT")
        with netfilter.snapshots():
            assert pbr.kill_switch(cfg, None, names) is False
            pbr._firewall(cfg, None, tunnels=names)
            assert pbr.kill_switch(cfg, None, names) is True
    pbr._routes(cfg, None, remove=True, tunnels=names)
    assert pbr.kill_switch(cfg, None, names) is False
    for item in dns.CHAINS:
        dns._sync(item, [])
    pbr._firewall(cfg, None, remove=True, tunnels=names)
    assert pbr.rule_snapshot(*key) == untouched
    assert "-A TEST_UNIFI -j RETURN" in pbr.rule_snapshot("iptables", "filter")
    print("Transaction rollback, DNS repair, zero rewrites, foreign rules and Xray guard verified.")
    with tempfile.TemporaryDirectory() as work:
        vpn_routes(cfg, Path(work))
    assert pbr.rule_snapshot(*key) == untouched


if __name__ == "__main__":
    if len(sys.argv) == 1:
        subprocess.run(["unshare", "--net", sys.executable, "-B", __file__,
                        os.readlink("/proc/self/ns/net")], check=True, timeout=60)
    else:
        scenario(sys.argv[1])
