"""Round trips through a UniFi-like stateful WAN. Only use isolated namespaces."""
from contextlib import contextmanager
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vless import direct_rules, netfilter, pbr

RAILS = (dict(rail="wgclt1", mark="0x21660000/0x3ffe0000", table=178, wan="eth3"),
         dict(rail="wgclt2", mark="0x21680000/0x3ffe0000", table=179, wan="eth3"))
FAMILIES = (("-4", "iptables", "10.77.0.", "192.0.2.", "198.51.100.8", 24, 32),
            ("-6", "ip6tables", "2001:db8:7::", "2001:db8:1::", "2001:db8:2::8", 64, 128))
SERVER = """
import select, socket, sys
listeners = []
for host in sys.argv[1:]:
    for kind, port in ((socket.SOCK_DGRAM, 53), (socket.SOCK_STREAM, 8443),
                       (socket.SOCK_DGRAM, 5300), (socket.SOCK_DGRAM, 5301)):
        s = socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET, kind)
        s.bind((host, port))
        if kind == socket.SOCK_STREAM:
            s.listen()
        listeners.append(s)
print("ready", flush=True)
while True:
    for s in select.select(listeners, [], [])[0]:
        if s.type == socket.SOCK_DGRAM:
            msg, peer = s.recvfrom(1024)
            s.sendto(b'reply:' + msg, peer)
        else:
            c, peer = s.accept()
            with c:
                c.settimeout(3)
                c.sendall(b'reply:' + c.recv(1024))
"""
CLIENT = """
import socket, sys
source, dest, mode = sys.argv[1:]
port = {'udp': 53, 'tcp': 8443, 'mismatch': 5300, 'filtered': 5301}[mode]
with socket.socket(socket.AF_INET6 if ':' in source else socket.AF_INET,
                   socket.SOCK_STREAM if mode == 'tcp' else socket.SOCK_DGRAM) as s:
    s.settimeout(1.2)
    s.bind((source, 0))
    try:
        s.connect((dest, port))
        s.sendall(b'lan')
        print('ok' if s.recv(64) == b'reply:lan' else 'invalid')
    except (TimeoutError, ConnectionError):
        print('blocked')
"""


def cmd(*args):
    return subprocess.run(list(map(str, args)), text=True, timeout=15, check=True, stdout=subprocess.PIPE).stdout


def setup(client, server):
    for dev, ns in (("br7", client), ("eth3", server)):
        cmd("ip", "link", "add", dev, "type", "veth", "peer", "name", "pc", "netns", ns)
        cmd("ip", "link", "set", dev, "up")
        cmd("ip", "-n", ns, "link", "set", "pc", "up")
    cmd("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1",
        "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.eth3.rp_filter=0")
    for af, tool, lan, wan, dest, width, host in FAMILIES:
        flags = ("nodad",) if af == "-6" else ()
        cmd("ip", af, "addr", "add", lan + "1/" + str(width), "dev", "br7", *flags)
        cmd("ip", af, "addr", "add", wan + "1/" + str(width), "dev", "eth3", *flags)
        cmd("ip", "-n", server, af, "addr", "add", wan + "2/" + str(width), "dev", "pc", *flags)
        cmd("ip", "-n", server, af, "addr", "add", dest + "/" + str(host), "dev", "lo", *flags)
        if af == "-6":
            cmd("ip", "-n", server, af, "route", "add", "default", "via", wan + "1")
        else:
            cmd(tool, "-t", "nat", "-A", "POSTROUTING", "-o", "eth3", "-j", "MASQUERADE")
        # Main handles connected LAN destinations before the marked and fallback tables.
        cmd("ip", af, "rule", "add", "priority", 32000, "lookup", "main")
        cmd("ip", af, "route", "add", "default", "via", wan + "2", "dev", "eth3", "table", 201)
        cmd("ip", af, "rule", "add", "priority", 65534, "lookup", 201)
        cmd("ip", af, "rule", "add", "priority", 65533, "fwmark", "0x10000/0x10000", "lookup", 251)
        cmd("ip", af, "route", "add", "blackhole", "default", "table", 251)
        pre = (tool, "-t", "mangle", "-A", "PREROUTING")
        for i, rail in enumerate(RAILS):
            src = lan + str(11 + i)
            cmd("ip", "-n", client, af, "addr", "add", src + "/" + str(width), "dev", "pc", *flags)
            cmd("ip", af, "rule", "add", "priority", 32521 + 2*i, "fwmark", rail["mark"], "lookup", rail["table"])
            cmd("ip", af, "route", "add", "blackhole", "default", "table", rail["table"])
            flagged = hex(int(rail["mark"].split("/")[0], 16) | 0x10000) + "/0x3fff0000"
            cmd(*pre, "-i", "br7", "-s", src, "-j", "MARK", "--set-xmark", flagged)
        cmd("ip", "-n", client, af, "route", "add", "default", "via", lan + "1")
        # UniFi restores the original PBR mark on replies, including those received after SNAT.
        masks = ("--nfmask", "0x3ffe0000", "--ctmask", "0x3ffe0000")
        cmd(*pre, "-m", "connmark", "--mark", "0x20000000/0x20000000", "-j", "CONNMARK", "--restore-mark", *masks)
        cmd(*pre, "-m", "state", "--state", "NEW", "-j", "CONNMARK", "--save-mark", *masks)
        cmd(*pre, "-i", "eth3", "-m", "conntrack", "--ctdir", "REPLY", "-m", "mark", "--mark",
            "0x20000000/0x20000000", "-m", "comment", "--comment", "restored-reply")
        # A foreign decision changed just the packet to a different managed rail.
        cmd(*pre, "-i", "eth3", "-p", "udp", "--sport", 5300, "-m", "mark", "--mark", RAILS[0]["mark"],
            "-j", "MARK", "--set-xmark", RAILS[1]["mark"])
        cmd(tool, "-A", "FORWARD", "-i", "eth3", "-p", "udp", "--sport", 5301,
            "-m", "comment", "--comment", "local-policy", "-j", "DROP")
    for rail in RAILS:
        pbr._firewall(rail, None, tunnels=())


def count(tool, table, chain, label):
    lines = cmd(tool, "-t", table, "-nvxL", chain).splitlines()
    return sum(int(line.split()[0]) for line in lines if label in line)


def scenario(client, server, path):
    setup(client, server)

    def request(family, member=0, mode="udp"):
        _, _, lan, _, dest, _, _ = family
        return cmd("ip", "netns", "exec", client, sys.executable, "-c", CLIENT, lan + str(11 + member), dest, mode).strip()

    process = subprocess.Popen(["ip", "netns", "exec", server, sys.executable, "-c", SERVER,
                                *(f[4] for f in FAMILIES)], stdout=subprocess.PIPE, text=True)
    lease = direct_rules.Lease(path)
    try:
        assert process.stdout.readline().strip() == "ready"
        before = {pair: pbr.rule_snapshot(*pair) for pair in direct_rules._TABLES}
        with patch.object(direct_rules.cloud_dns, "sync", return_value=False), netfilter.snapshots():
            assert not lease.prepare([rail["mark"] for rail in RAILS], ["br7"], "eth3")
        assert request(FAMILIES[0]) == "blocked"
        results = []
        for family in FAMILIES:
            tool = family[1]
            with netfilter.snapshots():
                lease.renew()
            for i, rail in enumerate(RAILS):
                for mode in ("udp", "tcp"):
                    received = request(family, i, mode)
                    results.append(received)
                    print(tool, rail["rail"], mode, received, flush=True)
            replies = count(tool, "mangle", "PREROUTING", "restored-reply")
            drops = count(tool, "filter", "FORWARD", ".block")
            print(tool, "restored replies", replies, "PBR drops", drops, flush=True)
            assert replies >= 4
        assert results == ["ok"] * 8, results
        for family in FAMILIES:
            tool = family[1]
            with netfilter.snapshots():
                lease.renew()
            drops = count(tool, "filter", "FORWARD", ".block")
            assert request(family, mode="mismatch") == "blocked"
            assert count(tool, "filter", "FORWARD", ".block") > drops
            assert request(family, mode="filtered") == "blocked"
            assert count(tool, "filter", "FORWARD", "local-policy") > 0
        print("Conflicting marks and independent WAN firewall drops preserved.", flush=True)
        lease.close()
        assert before == {pair: pbr.rule_snapshot(*pair) for pair in direct_rules._TABLES}
        assert request(FAMILIES[0]) == request(FAMILIES[1]) == "blocked"
        print("Dual-stack TCP and UDP replies, WAN NAT, both rails and closed return verified.", flush=True)
    finally:
        try:
            lease.close()
        finally:
            process.terminate()
            process.wait(timeout=5)


@contextmanager
def namespaces():
    prefix = "uv-direct-" + secrets.token_hex(4)
    made = []
    try:
        for role in ("router", "client", "server"):
            name = prefix + "-" + role
            cmd("ip", "netns", "add", name)
            made.append(name)
            cmd("ip", "-n", name, "link", "set", "lo", "up")
        yield made
    finally:
        for name in reversed(made):
            cmd("ip", "netns", "del", name)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        with namespaces() as (router, client, server):
            subprocess.run(["ip", "netns", "exec", router, sys.executable, __file__, router, client, server],
                           check=True, timeout=240)
    else:
        _, router, client, server = sys.argv
        if not router.startswith("uv-direct-") or cmd("ip", "netns", "identify").strip() != router:
            raise SystemExit("Private router namespace required")
        with tempfile.TemporaryDirectory() as tmp:
            scenario(client, server, Path(tmp) / "lease.json")
