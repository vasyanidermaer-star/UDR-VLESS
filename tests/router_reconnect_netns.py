"""Verify stale router sessions in isolated WAN and tunnel namespaces. No host routing changes."""
from contextlib import ExitStack
from pathlib import Path
import os
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vless import config, pbr, router_reconnect, router_policy, routing

cmd = pbr._run
REMOTE = "11.0.1.2"
OTHER = "11.0.1.3"
SERVICE = 21443


def responder(marker):
    import selectors
    sel = selectors.DefaultSelector()
    with ExitStack() as stack:
        for proto, bind in ((socket.SOCK_STREAM, REMOTE), (socket.SOCK_DGRAM, REMOTE), (socket.SOCK_DGRAM, OTHER)):
            listener = stack.enter_context(socket.socket(socket.AF_INET, proto))
            listener.bind((bind, SERVICE))
            if proto == socket.SOCK_STREAM:
                listener.listen(12)
            sel.register(listener, selectors.EVENT_READ, proto)
        print("ready", flush=True)
        while True:
            for key, _ in sel.select(1):
                if key.data == socket.SOCK_DGRAM:
                    data, addr = key.fileobj.recvfrom(1024)
                    key.fileobj.sendto(marker.encode(), addr)
                else:
                    conn, _ = key.fileobj.accept()
                    conn.sendall(marker.encode())
                    stack.enter_context(conn)


def client(stack, proto, dst, expected):
    s = stack.enter_context(socket.socket(socket.AF_INET, proto))
    s.settimeout(2)
    s.connect((dst, SERVICE))
    if proto == socket.SOCK_DGRAM:
        s.send(b"test")
    assert s.recv(64) == expected
    return s


def peer(dev, src, remote, marker, stack):
    ns = "uv-" + dev
    cmd("ip", "netns", "add", ns)
    cmd("ip", "link", "add", dev, "type", "veth", "peer", "name", dev + "p")
    cmd("ip", "link", "set", dev + "p", "netns", ns)
    cmd("ip", "addr", "add", src + "/24", "dev", dev)
    cmd("ip", "link", "set", dev, "up")
    prefix = ("ip", "netns", "exec", ns)
    cmd(*prefix, "ip", "addr", "add", remote + "/24", "dev", dev + "p")
    cmd(*prefix, "ip", "link", "set", dev + "p", "up")
    for addr in (REMOTE, OTHER):
        cmd(*prefix, "ip", "addr", "add", addr + "/32", "dev", dev + "p")
    proc = subprocess.Popen([*prefix, sys.executable, "-B", __file__, "server", marker],
                            stdout=subprocess.PIPE, text=True)
    stack.callback(proc.wait, timeout=4)
    stack.callback(proc.terminate)
    assert proc.stdout.readline().strip() == "ready"


def scenario():
    assert os.environ["UV_PARENT_NET"] != os.readlink("/proc/self/ns/net")
    assert os.environ["UV_PARENT_MNT"] != os.readlink("/proc/self/ns/mnt")
    assert not cmd("ip", "-o", "link", "show", "up")
    assert not cmd("ip", "-4", "route") and not cmd("ip", "-6", "route")
    assert cmd("findmnt", "-no", "PROPAGATION", "/").strip() == "private"
    cmd("mount", "-t", "tmpfs", "-o", "mode=755,size=4m", "tmpfs", "/run")
    with ExitStack() as stack:
        peer("wanlab", "192.0.2.1", "192.0.2.2", "WAN", stack)
        peer("vlmain", "198.18.253.1", "198.18.253.2", "TUN", stack)
        cmd("ip", "-4", "route", "add", "default", "via", "192.0.2.2", "dev", "wanlab")
        cmd("ip", "-4", "route", "add", "table", "178", "default", "via", "198.18.253.2",
            "dev", "vlmain", "proto", pbr.PROTO, "metric", str(pbr.METRIC))
        cfg = dict(rail="wgclt1", mark="0x200000/0x3ffe0000", table=178, wan="wanlab", ips=["192.0.2.42"],
                   routing=dict(router_pbr="primary"))
        cmd("ip", "-4", "rule", "add", "priority", "1000", "fwmark", cfg["mark"], "lookup", "178")
        cmd("ipset", "create", "UBIOS_SITE", "hash:ip", "family", "inet")
        cmd("ipset", "add", "UBIOS_SITE", REMOTE)
        cmd("iptables", "-t", "mangle", "-N", "UBIOS_PREROUTING_PBR")
        cmd("iptables", "-t", "mangle", "-A", "PREROUTING", "-j", "UBIOS_PREROUTING_PBR")
        cmd("iptables", "-t", "mangle", "-A", "UBIOS_PREROUTING_PBR", "-i", "br0",
            "-m", "set", "--match-set", "UBIOS_SITE", "dst", "-j", "MARK", "--set-xmark", "0x210000/0x3fff0000")
        cmd("iptables", "-t", "nat", "-A", "POSTROUTING", "-o", "vlmain", "-j", "MASQUERADE")
        for dev in ("all", "wanlab", "vlmain"):
            cmd("sysctl", "-qw", "net.ipv4.conf." + dev + ".rp_filter=0")
        old = client(stack, socket.SOCK_STREAM, REMOTE, b"WAN")
        other = client(stack, socket.SOCK_DGRAM, OTHER, b"WAN")
        udp = client(stack, socket.SOCK_DGRAM, REMOTE, b"WAN")
        base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        runtime = base / "run"
        runtime.mkdir()
        config.save(base / "config.json", cfg)
        manager = router_policy.Manager(base, runtime, routing.Chains())
        manager.reconcile(cfg, "vlmain", cfg["ips"], "primary")
        assert manager.view.get("receipt"), manager.view
        state = dict(generation=(base / "config.json").stat().st_mtime_ns, stamp=time.monotonic(),
                     active="vlmain", pbr_ok=True, latency={"vlmain": 70}, routing={"router_pbr": manager.view})
        config.save(runtime / "state.json", state)
        tunneled = client(stack, socket.SOCK_DGRAM, REMOTE, b"TUN")
        preview = router_reconnect.run(base, runtime)
        assert preview["tcp"] == preview["udp"] == 1, preview
        assert REMOTE not in str(preview)
        request = {"confirm": True, "code": preview["code"]}
        cmd("ipset", "del", "UBIOS_SITE", REMOTE)
        try:
            router_reconnect.run(base, runtime, fields=request)
        except ValueError:
            pass
        else:
            raise AssertionError("an old selection was accepted")
        cmd("ipset", "add", "UBIOS_SITE", REMOTE)
        request["code"] = router_reconnect.run(base, runtime)["code"]
        reply = router_reconnect.run(base, runtime, fields=request)
        assert reply["released"] == 2, reply
        assert router_reconnect.run(base, runtime)["count"] == 0
        assert old.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        client(stack, socket.SOCK_STREAM, REMOTE, b"TUN")
        for sock, marker in ((other, b"WAN"), (udp, b"TUN"), (tunneled, b"TUN")):
            sock.send(b"again")
            assert sock.recv(64) == marker
        print("Confirmed only old direct TCP and UDP moved, unrelated and already routed sessions stayed intact.")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "server":
        responder(sys.argv[2])
    elif len(sys.argv) > 1 and sys.argv[1] == "scenario":
        scenario()
    else:
        env = dict(os.environ, UV_PARENT_NET=os.readlink("/proc/self/ns/net"),
                   UV_PARENT_MNT=os.readlink("/proc/self/ns/mnt"))
        subprocess.run(["unshare", "--net", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc",
                        "--propagation", "private", sys.executable, "-B", __file__, "scenario"],
                       check=True, timeout=90, env=env)
