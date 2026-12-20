"""Two marked LAN clients, two live VLESS exits and a separately observable native WAN.

All addresses, including the public probe literals, belong to loopback interfaces
in isolated namespaces. The gateway has no upstream. Only the names of UniFi
routing tables and the local certificate authority are supplied by the fixture.
UDR_TEST_IPSEC=1 adds a real ESP tunnel to the routed site on kernels with VTI.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import http.server
import json
import os
from pathlib import Path
import secrets
import select
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch

from ipv6_netns import CFG, ID, PY, Probe, run
from vless import config, dnswire, ipv6, monitor, path_tools, pbr, profiles, quality, shared, wan

SCRIPT = str(Path(__file__).resolve())
V4 = "1.1.1.1"
OWNER = dict(CFG, ipv6="route", ips=["10.77.7.2", "10.77.8.2"])
for role, ip in zip(config.ROLES, OWNER["ips"]):
    OWNER[role] = "vless://" + ID + "@" + ip + ":12443?security=none&type=tcp"
SECOND = dict(rail="wgclt2", table=179, mark="0x220000/0x3ffe0000", wan=OWNER["wan"])
SOURCES = [(f"10.77.5.{n}", f"fd02:7::{n}") for n in (10, 11, 12)]


def ns(name, *args):
    return ["ip", "netns", "exec", name, *args]


def destinations(root, marker):
    # A TLS-only path probe sends no HTTP request. Xray may keep its server
    # socket open while a separate HTTPS check is already awaiting a reply.
    class LocalSite(http.server.ThreadingHTTPServer):
        def server_bind(self):
            # Avoid any reverse lookup of fixture addresses.
            socketserver.TCPServer.server_bind(self)
            self.server_name, self.server_port = self.server_address[:2]

    class LocalSite6(LocalSite):
        address_family = socket.AF_INET6

    class Listener(socketserver.ThreadingTCPServer):
        # A failed VLESS exit can leave a half-open connection here.
        # New probes need a separate handler during recovery.
        daemon_threads = True

    class Listener6(Listener):
        address_family = socket.AF_INET6

    class Response(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(90)
            try:
                while self.request.recv(16):
                    self.request.sendall((marker + "\n").encode())
            except (ConnectionError, TimeoutError):
                pass

    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.num_tickets = 0
    tls.load_cert_chain(root / "cert.pem", root / "key.pem")
    with ExitStack() as stack:
        if marker != "WAN":
            # Each physical server owns one additional, unique TLS destination.
            address = "8.8.8.8" if marker == "vlmain" else "9.9.9.9"
            unique = stack.enter_context(LocalSite((address, 443), Probe))
            unique.socket = tls.wrap_socket(unique.socket, server_side=True)
            threading.Thread(target=unique.serve_forever, daemon=True).start()
        for host, httpd, echo in ((V4, LocalSite, Listener), (ipv6.TARGET, LocalSite6, Listener6)):
            https = stack.enter_context(httpd((host, 443), Probe))
            https.socket = tls.wrap_socket(https.socket, server_side=True)
            server = stack.enter_context(echo((host, 5443), Response))
            for task in (https, server):
                threading.Thread(target=task.serve_forever, daemon=True).start()
        print("ready", flush=True)
        threading.Event().wait()


def client():
    print("ready", flush=True)
    for line in sys.stdin:
        src = line.strip()
        six = ":" in src
        try:
            with socket.socket(socket.AF_INET6 if six else socket.AF_INET, socket.SOCK_STREAM) as conn:
                conn.settimeout(2)
                conn.bind((src, 0))
                conn.connect((ipv6.TARGET if six else V4, 5443))
                with conn.makefile("rb") as stream:
                    while True:
                        conn.sendall(b"hello")
                        data = stream.readline(32).decode().strip()
                        print(data or "BLOCK", conn.getsockname()[1], flush=True)
                        # Keep the connection alive during a policy handover.
                        if sys.stdin.readline().strip() != "again":
                            break
        except OSError:
            print("BLOCK", 0, flush=True)


def exchange(pc, value):
    pc.stdin.write(value + "\n")
    pc.stdin.flush()
    assert select.select([pc.stdout], [], [], 6)[0], "no response from local client"
    return pc.stdout.readline().split()


def observe(pc, index, expected):
    for source in SOURCES[index]:
        result, port = exchange(pc, source)
        try:
            assert result == expected, (source, result, expected)
            if ":" in source and expected.startswith("vl"):
                slot = ("primary", "1")[index]
                rows = run("conntrack", "-L", "-f", "ipv6", "-p", "tcp", "-s", source,
                           "--sport", port, "--dport", "5443")
                reply = "dst=" + ipv6.address(slot, expected)
                assert reply in rows.split(), (source, slot, expected, reply, rows)
        finally:
            if port != "0":
                pc.stdin.write("done\n")
                pc.stdin.flush()


def vpn_sources(root, cfg, mgr, sites, node):
    """Two routed sites, including a next hop, use independent exits for the same TCP service."""
    from vless import chain, routing as lan_policy
    site, peer = sites
    network = "10.80.1.0/24"
    path = (network, "via", "10.77.9.2", "dev", "vti64")
    available = {(s["cidr"], s["interface"]) for s in lan_policy.discover_vpn_subnets(root)}
    assert {(network, "vti64"), ("10.80.2.0/24", "wgsts1000")} == available, available
    with ExitStack() as stack:
        def spawn_client(space):
            client = stack.enter_context(subprocess.Popen(ns(space, PY, SCRIPT, "client"),
                                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True))
            stack.callback(client.terminate)
            assert select.select([client.stdout], [], [], 20)[0] and client.stdout.readline().strip() == "ready"
            return client

        def expect(client, addr, expected):
            result, port = exchange(client, addr)
            if port != "0":
                client.stdin.write("done\n")
                client.stdin.flush()
            assert result == expected, (addr, result, expected, mgr.status())

        a, b = spawn_client(site), spawn_client(peer)
        # Reuse a learned domain pin. Other sources on the same VTI are neither
        # enrolled in the VPN policy nor subject to LAN destination overrides.
        first = dict(kind="vpn", value=network + "@vti64", target=node)
        second = dict(kind="vpn", value="10.80.2.0/24@wgsts1000", target="channel:primary:wgclt1")
        client = dict(kind="vpn", value="10.80.1.3@vti64", target="wan")
        rows = [first, second, client, *cfg["routing"]["assignments"]]
        local = dict(cfg, routing=dict(assignments=rows))

        def update():
            mgr.reconcile(local, "vlmain", local["ips"])
            status = mgr.status()
            assert status["ready"] and not status["error"], status
            return status

        assert not update()["missing"]
        expect(a, "10.80.1.2", "vlbackup")
        expect(a, "10.80.1.3", "WAN")
        expect(b, "10.80.2.2", "vlmain")
        expect(a, "10.77.9.2", "WAN")
        # A local site-to-site packet must never be redirected to a VLESS.
        run(*ns(site, "ping", "-n", "-c", "1", "-W", "3", "-I", "10.80.1.2", "10.80.2.2"))
        run(*ns(peer, "ping", "-n", "-c", "1", "-W", "3", "-I", "10.80.2.2", "10.77.5.12"))
        rows.pop()  # No DNS / destination sets, only source pins.
        first["target"], second["target"] = "role:primary:wgclt1:main", node
        update()
        expect(a, "10.80.1.2", "vlmain")
        expect(b, "10.80.2.2", "vlbackup")
        local = chain.exchanged(local, "backup", "main")
        update()
        expect(a, "10.80.1.2", "vlbackup")
        expect(b, "10.80.2.2", "vlbackup")
        local = chain.exchanged(local, "backup", "main")
        local["_exit_live"] = ["vlmain"]
        assert any(row["state"] == "blocked" for row in update()["exits"]["rows"])
        expect(b, "10.80.2.2", "BLOCK")
        expect(a, "10.80.1.2", "vlmain")
        local["_exit_live"] = list(config.NAMES)
        run("ip", "-4", "route", "del", *path)
        assert network in update()["missing"]
        run("ip", "-4", "route", "add", *path)
        expect(a, "10.80.1.2", "BLOCK")
        expect(a, "10.80.1.3", "BLOCK")
        expect(b, "10.80.2.2", "vlbackup")
        assert not update()["missing"]
        expect(a, "10.80.1.2", "vlmain")
        expect(a, "10.80.1.3", "WAN")
        local["routing"] = {}
        mgr.reconcile(local, "vlmain", local["ips"])
        assert not mgr.status()["error"] and mgr.status()["exits"] is None
        expect(b, "10.80.2.2", "WAN")
        assert "via 10.77.9.2 dev vti64" in run("ip", "-4", "route", "show", network)
        print("Site-to-site and host exits: TCP through both VLESS servers and WAN, local peers, loss and recovery OK",
              flush=True)


def routing(root, lan, sites):
    runtime = config.RUN = monitor.RUN = root / "run"
    runtime.mkdir()
    config.BASE = monitor.BASE = root
    os.environ["SSL_CERT_FILE"] = str(root / "cert.pem")
    config.save(root / "config.json", OWNER)
    generation = (root / "config.json").stat().st_mtime_ns
    tls = ssl.create_default_context(cafile=str(root / "cert.pem"))
    named = {(cfg["mark"], str(cfg["table"]), cfg["rail"]) for cfg in (OWNER, SECOND)}
    tunnels = {name: monitor.Tunnel(name, runtime) for name in config.NAMES}
    manager, policy = ipv6.Manager("primary", runtime, base=root), monitor.Failover()

    with ExitStack() as stack:
        pc = stack.enter_context(subprocess.Popen(ns(lan, PY, SCRIPT, "client"), stdin=subprocess.PIPE,
                                                 stdout=subprocess.PIPE, text=True))
        stack.callback(pc.terminate)
        assert select.select([pc.stdout], [], [], 40)[0] and pc.stdout.readline().strip() == "ready"
        for index in range(3):
            observe(pc, index, "WAN")
        print("Native dual-stack paths confirmed on all three clients", flush=True)
        stack.enter_context(patch.object(pbr, "_named_rules", return_value=named))
        stack.enter_context(patch.object(monitor, "_tls", return_value=tls))
        for index, cfg in enumerate((OWNER, SECOND)):
            run("ip", "-4", "rule", "add", "priority", str(1002 + index), "fwmark", cfg["mark"],
                "lookup", str(cfg["table"]))
            for tool, src in zip(("iptables", "ip6tables"), SOURCES[index]):
                run(tool, "-t", "mangle", "-A", "PREROUTING", "-i", "br7", "-s", src,
                    "-j", "MARK", "--set-xmark", cfg["mark"])
        profiles.set_shared("1", SECOND, ["backup", "main"])
        registry = root / profiles.REGISTRY
        config.save(registry, {"1": dict(profiles.read_registry(root)["1"], ipv6="route", recover=0)})
        for name, cfg in config.render(OWNER, OWNER["ips"]).items():
            tunnels[name].ensure(cfg)
            stack.callback(tunnels[name].close)
        pids = {dev: tun.child.pid for dev, tun in tunnels.items()}
        pool = stack.enter_context(ThreadPoolExecutor(max_workers=4))
        stack.callback(manager.close, OWNER)
        other = shared.Session("1", root, runtime)
        stack.callback(other.close)

        def measure(dev):
            start = time.monotonic()
            try:
                if monitor.https_status(dev, "https://" + V4 + "/", timeout=3):
                    return max(1, round(1000 * (time.monotonic() - start)))
            except OSError:
                pass
            return None

        def verify(first, second, *, keep_owner=False):
            def ready(active, report):
                return (report.get("active") == active and
                        report["status"] == ("routed" if active else "no_channel"))

            if keep_owner:
                previous = exchange(pc, SOURCES[0][1])
                assert previous[0] == first, previous
            limit = time.monotonic() + 55
            while True:
                latency = dict(zip(config.NAMES, pool.map(measure, config.NAMES)))
                reserved = profiles.route_only(profiles.read_registry(root))
                choices = monitor.route_candidates(policy, latency, reserved)
                policy.choose(choices, time.monotonic(), 0)
                active, ok, reason = monitor.apply_route(OWNER, policy, choices, active6=manager.previous(OWNER))
                assert ok, reason
                state = manager.reconcile(OWNER, active, pids.get(active), pool)
                config.save(runtime / "state.json", dict(generation=generation, stamp=time.monotonic(),
                            pids=pids, latency=latency, active=active, ipv6=state))
                assert other.step(pool, time.monotonic())
                borrowed = config.read(runtime / "profile-1/state.json")
                assert borrowed["kill_switch"] is True, borrowed
                if (active == first and borrowed["active"] == second and ready(first, state)
                        and ready(second, borrowed["ipv6"])):
                    break
                assert time.monotonic() < limit, (first, second, latency, active, state, borrowed)
                time.sleep(.1)
            assert all(tun.child.poll() is None and tun.child.pid == pids[n] for n, tun in tunnels.items())
            assert pbr.kill_switch(OWNER, first, config.NAMES, active6=first) is True
            if keep_owner:
                assert exchange(pc, "again") == previous, "another policy broke the owner's current IPv6 flow"
                pc.stdin.write("done\n")
                pc.stdin.flush()
                print("Existing TCP connection survived the other profile's IPv6 handover", flush=True)
            observe(pc, 0, first or "BLOCK")
            observe(pc, 1, second or "BLOCK")
            observe(pc, 2, "WAN")
            print("Actual IPv4 and IPv6 destinations:", first, second, "WAN", flush=True)

        def outage(index, blocked):
            run("iptables", "-I" if blocked else "-D", "OUTPUT", "-o", OWNER["wan"], "-p", "tcp",
                "-d", OWNER["ips"][index], "--dport", "12443", "-j", "REJECT", "--reject-with", "tcp-reset")

        verify("vlmain", "vlbackup")
        # Real bidirectional TCP using an assigned DNS address. Observe
        # the server at the far end, including when a pin is not active.
        from test_routing import query, answer
        from vless import chain, routing as lan_policy, roles
        exit_manager = lan_policy.Manager(root, runtime)
        node = "vless:primary:wgclt1:" + chain.node_id(chain.servers(OWNER)[1])
        selection = dict(kind="domain",value="site.example",target=node)
        cfg = dict(OWNER, dns=dict(router=True), _guard_confirmed=True, _exit_live=list(pids),
                   _active6="vlmain",routing=dict(assignments=[selection]))

        def choose_exit(target, expected, *, learn=False):
            selection["target"] = target
            exit_manager.reconcile(cfg, "vlmain", cfg["ips"])
            status = exit_manager.status()
            assert status["ready"] and not status["error"], status
            if learn:
                msg = query("test.site.example")
                exit_manager.learn(msg,answer(msg,V4,ttl=900))
            for source in SOURCES[:2]:
                result, port = exchange(pc,source[0])
                if port != "0":
                    pc.stdin.write("done\n")
                    pc.stdin.flush()
                assert result == expected, (source[0],result,expected,status)

        try:
            choose_exit(node, "vlbackup", learn=True)
            existing = exchange(pc, SOURCES[0][0])
            assert existing[0] == "vlbackup", existing
            # Make the pinned server the active primary and then demote it.
            # A global cleanup by NAT address would also kill this TCP socket.
            for new, old in (("vlbackup", "vlmain"), ("vlmain", "vlbackup")):
                cfg = chain.exchanged(cfg, "backup", "main")
                names = chain.names("primary", cfg)
                pbr.reconcile(cfg, new, names)
                exit_manager.reconcile(cfg, new, cfg["ips"])
                assert not exit_manager.status()["error"], exit_manager.status()
                assert monitor.has_pins(cfg)
                monitor.forget_ipv4(config.TUN_IP[old], cfg, shared=monitor.has_pins(cfg))
                assert exchange(pc, "again") == existing, "pinned TCP connection interrupted"
            pc.stdin.write("done\n")
            pc.stdin.flush()
            print("Established TCP connection on an exact VLESS pin survived both handovers.", flush=True)
            choose_exit("role:primary:wgclt1:main","vlmain")
            cfg = chain.exchanged(cfg,"backup","main")
            choose_exit("role:primary:wgclt1:main","vlbackup")
            choose_exit("role:primary:wgclt1:backup","vlmain")
            choose_exit(node,"vlbackup")
            cfg = chain.exchanged(cfg,"backup","main")
            choose_exit("channel:1:wgclt2","vlbackup")
            choose_exit("wan","WAN")
            cfg["_exit_live"] = ["vlmain"]
            choose_exit(node,"BLOCK")
            cfg["_exit_live"] = list(pids)
            choose_exit(node,"vlbackup")
            vpn_sources(root, cfg, exit_manager, sites, node)
        finally:
            exit_manager.cleanup()
        print("TCP round trips verified WAN, profile, position, physical VLESS and blocked pin on two clients.", flush=True)
        verify("vlmain", "vlbackup")

        for desired in ("vlmain","vlbackup"):
            entry = profiles.read_registry(root)["1"]
            change = pool.submit(roles.swap, "1", chain.role_revision(entry, config.read(root / "config.json")), root, runtime, 12,
                                 rail=entry["rail"], assignment=("backup","main"))
            while not change.done():
                other.step(pool, time.monotonic())
                time.sleep(.1)
            assert change.result()
            verify("vlmain", desired)
        print("Exchange of shared roles verified through the running owner and both IP families.",flush=True)
        for role, address in (("main","9.9.9.9"), ("backup","8.8.8.8")):
            args = dict(profile="1", role=role, direct=False, method="auto", count=1, target=address)
            response = path_tools.run("path-ping", args)
            assert response["ok"] and response["results"][role]["method"] == "tcp_tls", response
        # Reproduce the overlap even if this Xray build forwards EOF immediately.
        with dnswire.bound_socket("vlbackup", "9.9.9.9", 443, socket.SOCK_STREAM, time.monotonic() + 2) as raw:
            with tls.wrap_socket(raw, server_hostname="dns.quad9.net"):
                assert monitor.https_status("vlbackup", quality.QUAD9)
        for dev in config.NAMES:
            sample = quality.series(dev, 3, quality.targets(4), threading.Event())
            assert sample["valid"] and sample["failed"] == 1, (dev, sample)
        print("Shared diagnostics reached the correct unique TLS origin on both VLESS exits. One of three destinations unavailable per exit.", flush=True)
        outage(0, True)
        verify("vlbackup", "vlbackup")
        outage(1, True)
        verify(None, None)

        # A separate consent is required even if both physical exits are down.
        grant = dict(profile="1", current=wan.current("1", root), allowed=True, confirm_direct=True)
        wan.configure(grant, root)
        assert other.step(pool, time.monotonic())
        assert not wan.leased(config.read(other.worker / "state.json"))
        windows = {name: monitor.ProbeWindow() for name in config.NAMES}
        for _ in range(monitor.FAILS):
            tasks = {name: pool.submit(monitor.timed_probe, name, 2) for name in windows}
            for name, task in tasks.items():
                ms, failures, elapsed = task.result()
                assert ms is None, (name, ms)
                windows[name].observe(time.monotonic(), ms, failures, elapsed)
        now = time.monotonic()
        assert all(w.offline(now) for w in windows.values()), [w.errors for w in windows.values()]
        owner_state = config.read(runtime / "state.json")
        proof = dict(owner_state, stamp=now, confirmed_down=list(windows),
                     quality={dev: w.details(now, "https") for dev, w in windows.items()})
        config.save(runtime / "state.json", proof)
        assert other.step(pool, time.monotonic())
        borrower = profiles.read_registry(root)["1"]
        row = config.read(other.worker / "state.json")
        assert wan.leased(row) and wan.verify(borrower) and row["kill_switch"] is False, row
        assert pbr.kill_switch(OWNER, None, config.NAMES)
        assert exchange(pc, SOURCES[1][0])[0] == "WAN"
        pc.stdin.write("done\n")
        pc.stdin.flush()
        assert exchange(pc, SOURCES[1][1])[0] == "BLOCK"
        observe(pc, 0, "BLOCK")
        observe(pc, 2, "WAN")
        # Revoking consent must close the kernel gate before the next worker tick.
        wan.configure(dict(grant, allowed=False, confirm_direct=False), root)
        assert not wan.verify(borrower)
        observe(pc, 1, "BLOCK")
        assert other.step(pool, time.monotonic())
        assert pbr.kill_switch(borrower, None, other.policy.names)
        print("Shared WAN lease verified only for authorized IPv4, isolated from owner and IPv6, revoked before the next tick.", flush=True)
        outage(0, False)
        verify("vlmain", "vlmain")
        outage(1, False)
        verify("vlmain", "vlbackup", keep_owner=True)
        profiles.set_shared("1", SECOND, ["backup", "main"], only=True)
        outage(0, True)
        verify(None, "vlbackup")
        profiles.set_shared("1", SECOND, ["backup", "main"], only=False)
        verify("vlbackup", "vlbackup")
        outage(0, False)
        verify("vlmain", "vlbackup")
        print("Reserving a healthy backup affected only the owner, release restored failover", flush=True)
        other.close()
        observe(pc, 0, "vlmain")
        observe(pc, 1, "BLOCK")
        observe(pc, 2, "WAN")
        print("Two shared VLESS clients, independent failover, blocked failure and recovery verified", flush=True)


def main():
    key = "usv" + secrets.token_hex(4)
    router, lan, gateway, main_vps, backup_vps, site, peer = [key + s for s in "rlgmbsp"]

    def ip(space, *args):
        return run("ip", "-n", space, *args)

    def connect(left, dev, right, prefix):
        ip(left, "link", "add", dev, "type", "veth", "peer", "name", "eth0", "netns", right)
        for n, (space, interface) in enumerate(((left, dev), (right, "eth0")), 1):
            ip(space, "link", "set", interface, "up")
            ip(space, "addr", "add", prefix + str(n) + "/24", "dev", interface)
        ip(right, "-4", "route", "add", "default", "via", prefix + "1")

    def ipsec(dev, transit):
        # Disposable ESP states in isolated namespaces. Only the VTI connects
        # the two sites at layer 3; its underlay has no default route.
        connect(router, "underlay", site, "172.31.210.")
        ip(site, "route", "del", "default")
        keys = {n: "0x" + secrets.token_hex(20) for n in (1, 2)}
        underlay = {n: "172.31.210." + str(n) for n in keys}
        for n, space in enumerate((router, site), 1):
            ip(space, "link", "add", dev, "type", "vti", "local", underlay[n],
               "remote", underlay[3-n], "key", "64")
            ip(space, "link", "set", dev, "up")
            ip(space, "addr", "add", transit + str(n) + "/24", "dev", dev)
            run(*ns(space, "sysctl", "-qw", "net.ipv4.conf." + dev + ".disable_policy=1"))
            for k, key in keys.items():
                ip(space, "xfrm", "state", "add", "src", underlay[k], "dst", underlay[3-k],
                   "proto", "esp", "spi", str(6400+k), "reqid", str(6400+k), "mode", "tunnel",
                   "aead", "rfc4106(gcm(aes))", key, "128")
            for direction in ("out", "in", "fwd"):
                k = n if direction == "out" else 3-n
                ip(space, "xfrm", "policy", "add", "src", "0.0.0.0/0", "dst", "0.0.0.0/0",
                   "dir", direction, "mark", "64", "tmpl", "src", underlay[k], "dst", underlay[3-k],
                   "proto", "esp", "reqid", str(6400+k), "mode", "tunnel")
        ip(site, "route", "add", "default", "via", transit + "1", "dev", dev)

    def neighbour(space, interface, remote, dev, ip6):
        info, = json.loads(ip(remote, "-j", "link", "show", "dev", dev))
        ip(space, "-6", "neigh", "replace", ip6, "dev", interface, "lladdr", info["address"], "nud", "permanent")

    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        root = Path(tmp)
        for space in (router, lan, gateway, main_vps, backup_vps, site, peer):
            run("ip", "netns", "add", space)
            stack.callback(run, "ip", "netns", "del", space)
            ip(space, "link", "set", "lo", "up")
            run(*ns(space, "sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=0",
                    "net.ipv6.conf.default.disable_ipv6=0", "net.ipv6.conf.default.accept_dad=0"))
        connect(router, "br7", lan, "10.77.5.")
        connect(router, OWNER["wan"], gateway, "10.77.6.")
        ip(gateway, "-4", "route", "del", "default")
        ip(gateway, "-4", "route", "add", "10.77.5.0/24", "via", "10.77.6.1")
        ip(router, "-4", "route", "add", "default", "via", "10.77.6.2")
        # Separate the remote LANs from the transit prefixes.
        esp = os.environ.get("UDR_TEST_IPSEC") == "1"
        for space, dev, transit, network in ((site, "vti64", "10.77.9.", "10.80.1."),
                                             (peer, "wgsts1000", "10.77.10.", "10.80.2.")):
            if esp and space == site:
                ipsec(dev, transit)
            else:
                connect(router, dev, space, transit)
            ip(space, "-4", "addr", "add", network + "2/32", "dev", "lo")
            ip(router, "-4", "route", "add", network + "0/24", "via", transit + "2", "dev", dev)
            for net in (network, transit):
                ip(gateway, "-4", "route", "add", net + "0/24", "via", "10.77.6.1")
        ip(site, "-4", "addr", "add", "10.80.1.3/32", "dev", "lo")
        connect(gateway, "main", main_vps, "10.77.7.")
        connect(gateway, "backup", backup_vps, "10.77.8.")
        for space, dev, addr in ((router, "br7", "fd02:7::1/64"), (router, OWNER["wan"], "2001:db8:7::1/64"),
                                 (gateway, "eth0", "2001:db8:7::2/64")):
            ip(space, "-6", "addr", "add", addr, "dev", dev, "nodad")
        for address, address6 in SOURCES:
            ip(lan, "-4", "addr", "add", address + "/24", "dev", "eth0")
            ip(lan, "-6", "addr", "add", address6 + "/64", "dev", "eth0", "nodad")
            neighbour(router, "br7", lan, "eth0", address6)
        neighbour(lan, "eth0", router, "br7", "fd02:7::1")
        neighbour(router, OWNER["wan"], gateway, "eth0", "2001:db8:7::2")
        neighbour(gateway, "eth0", router, OWNER["wan"], "2001:db8:7::1")
        ip(lan, "-6", "route", "add", "default", "via", "fd02:7::1")
        ip(router, "-6", "route", "add", "default", "via", "2001:db8:7::2")
        ip(gateway, "-6", "route", "add", "fd02:7::/64", "via", "2001:db8:7::1")
        run(*ns(router, "sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1"))
        run(*ns(gateway, "sysctl", "-qw", "net.ipv4.ip_forward=1"))
        (root / "xray").symlink_to(Path(os.environ["XRAY_BIN"]).resolve(strict=True))
        config.save(root / "server.json", dict(log=dict(loglevel="warning"),
                    inbounds=[dict(listen="0.0.0.0", port=12443, protocol="vless",
                                   settings=dict(clients=[dict(id=ID)], decryption="none"))],
                    outbounds=[dict(protocol="freedom")]))
        run("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
            "-subj", "/CN=one.one.one.one", "-addext",
            "subjectAltName=DNS:one.one.one.one,DNS:dns.quad9.net,IP:8.8.8.8,IP:9.9.9.9,IP:" + V4,
            "-keyout", str(root / "key.pem"), "-out", str(root / "cert.pem"))

        def start(space, *args, **kwargs):
            proc = stack.enter_context(subprocess.Popen(ns(space, *args), **kwargs))
            stack.callback(proc.terminate)
            return proc

        for space, marker in ((gateway, "WAN"), (main_vps, "vlmain"), (backup_vps, "vlbackup")):
            ip(space, "-4", "addr", "add", V4 + "/32", "dev", "lo")
            ip(space, "-6", "addr", "add", ipv6.TARGET + "/128", "dev", "lo", "nodad")
            if space != gateway:
                address = "8.8.8.8" if marker == "vlmain" else "9.9.9.9"
                ip(space, "-4", "addr", "add", address + "/32", "dev", "lo")
                start(space, str(root / "xray"), "run", "-c", str(root / "server.json"))
            responder = start(space, PY, SCRIPT, "site", tmp, marker, stdout=subprocess.PIPE, text=True)
            assert select.select([responder.stdout], [], [], 40)[0] and responder.stdout.readline().strip() == "ready", marker
            print("Local destination ready:", marker, flush=True)
        subprocess.run(ns(router, PY, SCRIPT, "router", tmp, lan, site, peer), check=True, timeout=360)
        if esp:
            for space in (router, site):
                link, = json.loads(ip(space, "-j", "-s", "link", "show", "dev", "vti64"))
                assert all(link["stats64"][way]["packets"] >= 10 for way in ("rx", "tx")), link
            print("Site-to-site ESP tunnel: bidirectional VTI traffic verified", flush=True)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        main()
    elif sys.argv[1] == "site":
        destinations(Path(sys.argv[2]), sys.argv[3])
    elif sys.argv[1] == "client":
        client()
    elif sys.argv[1] == "router":
        routing(Path(sys.argv[2]), sys.argv[3], sys.argv[4:])
