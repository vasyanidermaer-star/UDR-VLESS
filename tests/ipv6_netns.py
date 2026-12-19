"""Disposable IPv6 LAN, real client/server VLESS, HTTPS and native WAN fallback trap."""
from concurrent.futures import ThreadPoolExecutor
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

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vless import config, guard_policy, ipv6, monitor, pbr, routing, selftest, wan


PY = sys.executable
SCRIPT = str(Path(__file__).resolve())
ID = "abc12345-1234-1234-1234-123456789abc"
# Bound to the local server namespace only, like ipv6.TARGET. The server
# rejects documentation ranges, so use the same test address as the VLESS lab.
SITE4 = "1.1.1.1"
CLIENT4 = "10.77.7.10"
CFG = dict(rail="wgclt1", table=178, mark="0x200000/0x3ffe0000", wan="wan6",
           mtu=1400, ips=["10.77.6.2", "10.77.6.3"], recover=0)
for role, ip in zip(config.ROLES, CFG["ips"]):
    CFG[role] = "vless://" + ID + "@" + ip + ":12443?security=none&type=tcp"


def run(*args, timeout=15):
    return subprocess.check_output(args, text=True, timeout=timeout).strip()


class Site(http.server.HTTPServer):
    address_family = socket.AF_INET6


class Probe(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(204)
        self.end_headers()

    def log_message(self, *_):
        pass


class Echo(socketserver.TCPServer):
    address_family = socket.AF_INET6


class Marker(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.recv(20)
        self.request.sendall(b"WAN" if self.client_address[0].startswith(("fd02:", "10.77.7.")) else b"VLESS")


def site(root):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(root / "cert.pem", root / "key.pem")
    with Site((ipv6.TARGET, 443), Probe) as https, Echo((ipv6.TARGET, 5443), Marker) as echo, \
            socketserver.TCPServer((SITE4, 5443), Marker) as echo4:
        https.socket = tls.wrap_socket(https.socket, server_side=True)
        threading.Thread(target=https.serve_forever, daemon=True).start()
        threading.Thread(target=echo4.serve_forever, daemon=True).start()
        print("ready", flush=True)
        echo.serve_forever()


def client(source):
    try:
        with socket.socket(socket.AF_INET6 if ":" in source else socket.AF_INET, socket.SOCK_STREAM) as conn:
            conn.settimeout(1.7)
            conn.bind((source, 0))
            conn.connect((ipv6.TARGET if ":" in source else SITE4, 5443))
            conn.sendall(b"hello")
            print(conn.recv(32).decode() or "BLOCK")
    except OSError:
        print("BLOCK")


def vpn_clients(root, lan, wg, teleport):
    """Ensure the unmarked IPv6 guard follows the selected server interfaces."""
    policy = {"extra_subnets": "10.8.0.0/24@wgsrv0\n10.9.0.0/24@tlprt0"}
    cfg = dict(CFG, routing=policy)
    manager = routing.Manager(root, root)

    def visit(space, idx, expected):
        got = run("ip", "netns", "exec", space, PY, SCRIPT, "client", f"fd02:{idx}::10")
        assert got == expected, (got, expected, idx, manager.status())

    def observe(missing):
        manager.reconcile(cfg, None, [])
        state = manager.status()
        assert state["ready"] and not state["error"] and len(state["missing"]) == missing, state
        visit(lan, 7, "WAN")

    def hits():
        counters = run("ip6tables", "-nvxL", "UVR6G")
        return sum(int(row.split()[0]) for row in counters.splitlines()
                   if len(row.split()) > 2 and row.split()[2] == "DROP")

    visit(wg, 8, "WAN")
    visit(teleport, 9, "WAN")
    try:
        # Even on the first observation without any connected IPv4 route.
        observe(2)
        before = hits()
        visit(wg, 8, "BLOCK")
        visit(teleport, 9, "BLOCK")
        assert hits() >= before + 2
        for index, name in ((8, "wgsrv0"), (9, "tlprt0")):
            run("ip", "addr", "add", f"10.{index}.0.1/24", "dev", name)
        policy["extra_subnets"] = "10.8.0.0/24\n10.9.0.0/24"
        observe(0)
        run("ip", "addr", "del", "10.8.0.1/24", "dev", "wgsrv0")
        observe(1)
        before = hits()
        visit(wg, 8, "BLOCK")
        assert hits() > before
        policy["extra_subnets"] = "10.9.0.0/24"
        observe(0)
        visit(wg, 8, "WAN")
        visit(teleport, 9, "BLOCK")
    finally:
        manager.cleanup()
    visit(teleport, 9, "WAN")
    print("IPv6 for WireGuard Server and Teleport: binding, route loss and cleanup OK", flush=True)


def forwarding_guard(root, cfg, test):
    """A native WAN rule must remain subject to UniFi and expire even when all workers stop."""
    run("iptables", "-t", "mangle", "-A", "PREROUTING", "-i", "br7", "-s", CLIENT4,
        "-j", "MARK", "--set-xmark", cfg["mark"])
    test("VLESS", CLIENT4)
    selected = ("priority", "991", "to", SITE4 + "/32", "lookup", "main")
    run("ip", "-4", "rule", "add", *selected)
    test("BLOCK", CLIENT4)
    session = guard_policy.Session(root, "primary")
    revision = (root / "config.json").stat().st_mtime_ns

    def select(mode):
        row = wan.listing(root, config.RUN)["primary"]
        assert not row["allowed"]
        guard_policy.configure(dict(profile="primary", current=row["guard"]["current"], mode=mode,
                                    confirm_native=mode != "strict"), root)

    def renew(mode):
        settings = session.prepare(cfg, revision, True)
        assert pbr.native(settings) == guard_policy.MODES[mode]
        pbr.reconcile(settings, "vlmain")
        assert pbr.kill_switch(settings, "vlmain") is False
        evidence = session.finish(settings, revision, "vlmain", config.NAMES)
        assert evidence.get("native_mode") == mode, evidence
        state = dict(generation=revision, stamp=time.monotonic(), active="vlmain", pbr_ok=True,
                     kill_switch=False, ipv6=dict(status="blocked"), **evidence)
        config.save(config.RUN / "state.json", state)
        observed = selftest._profile(cfg, config.NAMES, state, True, revision, selftest._firewall_snapshot(), root)
        assert observed["ok"] and observed.get("native_mode") == mode, observed
        assert observed["guard_ipv4"] == (mode == "ipv6") and not observed["guard_ipv6"]
        assert ipv6.inspect(root, config.RUN)["profiles"]["primary"]["status"] == "native"
        return evidence["native_until"]

    select("ipv6")
    cold = session.prepare(cfg, revision, True)
    pbr.reconcile(cold, "vlmain")
    test("BLOCK")
    renew("ipv6")
    test("WAN")
    test("BLOCK", CLIENT4)
    # A lower priority firewall DROP is still effective. UDR-VLESS did not add an ACCEPT.
    rule = ("FORWARD", "-s", "fd02:7::10", "-o", "wan6", "-j", "DROP")
    run("ip6tables", "-A", *rule)
    test("BLOCK")
    run("ip6tables", "-D", *rule)
    select("both")
    until = renew("both")
    test("WAN")
    test("WAN", CLIENT4)
    print("Explicit UniFi forwarding, IPv6 alone and dual stack, lower firewall rules verified", flush=True)
    time.sleep(max(0, until + 2 - time.monotonic()))
    test("BLOCK")
    test("BLOCK", CLIENT4)
    test("WAN", "fd02:7::11")
    assert not wan.listing(root, config.RUN)["primary"]["guard"]["active"]
    renew("both")
    select("strict")
    test("BLOCK")
    test("BLOCK", CLIENT4)
    run("ip", "-4", "rule", "del", *selected)
    strict = session.prepare(cfg, revision, True)
    pbr.reconcile(strict, "vlmain")
    assert not session.finish(strict, revision, "vlmain", config.NAMES)
    session.close(cfg)
    assert pbr.kill_switch(cfg, "vlmain")
    assert not any(pbr.native_set(cfg, family) in run("ipset", "list", "-n").splitlines() for family in (4, 6))
    test("VLESS", CLIENT4)
    print("Kernel expired both WAN exceptions without a controller, explicit revocation restored strict rules", flush=True)


def scenario(root, lan):
    config.BASE = monitor.BASE = root
    config.RUN = monitor.RUN = root / "run"
    config.RUN.mkdir()
    cfg = dict(CFG)
    config.save(root / "config.json", cfg)
    pbr.detect = lambda _: pbr._validate(cfg)
    tls = ssl.create_default_context(cafile=str(root / "cert.pem"))
    monitor._tls = lambda: tls
    run("ip", "-4", "rule", "add", "priority", "1002", "fwmark", cfg["mark"], "lookup", "178")
    run("ip6tables", "-t", "mangle", "-A", "PREROUTING", "-i", "br7", "-s", "fd02:7::10",
        "-j", "MARK", "--set-xmark", cfg["mark"])
    pipes = {n: monitor.Tunnel(n, config.RUN) for n in config.NAMES}
    configs = config.render(cfg, cfg["ips"])
    class CheckedManager(ipv6.Manager):
        def _apply(self, *args):
            try:
                return super()._apply(*args)
            except Exception as exc:
                print("IPv6 configuration:", repr(exc), flush=True)
                raise

    mgr = CheckedManager("primary", config.RUN)

    def test(expected, source="fd02:7::10"):
        observed = run("ip", "netns", "exec", lan, PY, SCRIPT, "client", source)
        if observed != expected:
            print("Router routes", run("ip", "-6" if ":" in source else "-4", "route", "show", "table", "all"), flush=True)
            print("Router filter", run("ip6tables" if ":" in source else "iptables", "-nvL", "FORWARD"), flush=True)
        assert observed == expected, (observed, expected, source)

    def change(mode):
        nonlocal cfg
        ipv6.configure(dict(profile="primary", current=ipv6.revision(cfg), mode=mode), root)
        cfg = config.read(root / "config.json")

    def tick(name, desired):
        deadline = time.monotonic() + 14
        while time.monotonic() < deadline:
            pbr.reconcile(cfg, name, active6=mgr.previous(cfg))
            status = mgr.reconcile(cfg, name, pipes[name].child.pid if name else None, pool)
            if status["status"] == desired:
                return status
            if status["status"] not in ("checking", "routed"):
                break
            time.sleep(.15)
        print("IPv6 policy", ipv6.policy(cfg, "primary", check_only=True), flush=True)
        print("IPv6 tables", run("ip", "-j", "-6", "-N", "route", "show", "table", "178"), flush=True)
        print("IPv6 FIB", ipv6.lookup(cfg["mark"]), flush=True)
        print("IPv6 guard", run("ip6tables", "-nvL", "FORWARD"), flush=True)
        raise AssertionError((status, desired))

    with ThreadPoolExecutor(max_workers=1) as pool:
        try:
            for name in config.NAMES:
                # Only this disposable fixture has synthetic credentials.
                # Preserve Xray diagnostics here, never in the UDR service.
                configs[name]["log"] = {"loglevel": "warning"}
                spawn = subprocess.Popen
                def visible(cmd, **kwargs):
                    return spawn(cmd, **dict(kwargs, stdout=None, stderr=None))
                with patch.object(subprocess, "Popen", visible):
                    pipes[name].ensure(configs[name])
            tick("vlmain", "blocked")
            test("WAN", "fd02:7::11")
            test("BLOCK")
            forwarding_guard(root, cfg, test)
            change("route")
            for name in config.NAMES:
                result = tick(name, "routed")
                assert result["active"] == name and ipv6.effective(cfg, name), result
                assert ipv6.policy(cfg, "primary", check_only=True) == "managed"
                assert ipv6.verified_guard(cfg, run("ip6tables", "-S", "FORWARD"), name)
                test("VLESS")
                test("WAN", "fd02:7::11")
            tick(None, "no_channel")
            test("BLOCK")
            with patch.object(ipv6, "probe", return_value=None):
                tick("vlmain", "probe_failed")
                test("BLOCK")
            change("block")
            tick("vlmain", "blocked")
            assert ipv6.policy(cfg, "primary", check_only=True) == "absent"
            assert ipv6.defaults(cfg, config.NAMES) == (False, [])
            assert all((ipv6.address("primary", n), 128) not in ipv6._addr(n) for n in config.NAMES)
            test("BLOCK")
            run("ip", "-6", "rule", "add", "priority", "1002", "fwmark", cfg["mark"], "lookup", "178")
            change("route")
            tick("vlbackup", "routed")
            test("VLESS")
            mgr.close(cfg)
            assert ipv6.policy(cfg, "primary", check_only=True) == "unifi"
            test("BLOCK")
            print("IPv6 VLESS TUN, real HTTPS, native/managed policy, failover and closed failure: OK", flush=True)
        finally:
            mgr.close(cfg)
            for pipe in pipes.values():
                pipe.close()


def main():
    key = secrets.token_hex(4)
    r, lan, srv, wg, teleport = ["uv6-" + key + n for n in "rlsgt"]
    spaces, jobs, links = [], [], []

    def ip(ns, *args):
        return run("ip", "-n", ns, *args)

    def ns(space, *args):
        return ["ip", "netns", "exec", space, *args]

    def link(n, peer, dev, router_ip, host_ip):
        a, b = "r" + n + key, "h" + n + key
        links.extend((a, b))
        run("ip", "link", "add", a, "type", "veth", "peer", "name", b)
        for space, name, new, addr in ((r, a, dev, router_ip), (peer, b, "eth0", host_ip)):
            run("ip", "link", "set", name, "netns", space)
            ip(space, "link", "set", name, "name", new)
            ip(space, "link", "set", new, "up")
            ip(space, "-6", "addr", "add", addr, "dev", new, "nodad")
        # Deterministic two-host L2 fixture. IPv6 neighbour discovery on
        # freshly created veth peers can outlast the closed-path deadline.
        def neighbour(space, interface, other, remote, address):
            info, = json.loads(ip(other, "-j", "link", "show", "dev", remote))
            ip(space, "-6", "neigh", "replace", address.partition("/")[0], "dev", interface,
               "lladdr", info["address"], "nud", "permanent")
        neighbour(peer, "eth0", r, dev, router_ip)
        neighbour(r, dev, peer, "eth0", host_ip)
        if peer == lan:
            neighbour(r, dev, peer, "eth0", "fd02:7::11")

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        try:
            for space in (r, lan, srv, wg, teleport):
                run("ip", "netns", "add", space)
                spaces.append(space)
                ip(space, "link", "set", "lo", "up")
                run(*ns(space, "sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=0",
                        "net.ipv6.conf.default.disable_ipv6=0", "net.ipv6.conf.default.accept_dad=0"))
            link("l", lan, "br7", "fd02:7::1/64", "fd02:7::10/64")
            link("w", srv, "wan6", "2001:db8:7::1/64", "2001:db8:7::2/64")
            for index, peer, name in ((8, wg, "wgsrv0"), (9, teleport, "tlprt0")):
                link(str(index), peer, name, f"fd02:{index}::1/64", f"fd02:{index}::10/64")
                ip(peer, "-6", "route", "add", "default", "via", f"fd02:{index}::1")
                ip(srv, "-6", "route", "add", f"fd02:{index}::/64", "via", "2001:db8:7::1")
            ip(lan, "-6", "addr", "add", "fd02:7::11/64", "dev", "eth0", "nodad")
            ip(lan, "-6", "route", "add", "default", "via", "fd02:7::1")
            ip(r, "-6", "route", "add", "default", "via", "2001:db8:7::2")
            ip(srv, "-6", "route", "add", "fd02:7::/64", "via", "2001:db8:7::1")
            ip(srv, "-6", "addr", "add", ipv6.TARGET + "/128", "dev", "lo", "nodad")
            ip(r, "addr", "add", "10.77.6.1/24", "dev", "wan6")
            ip(r, "addr", "add", "10.77.7.1/24", "dev", "br7")
            ip(lan, "addr", "add", CLIENT4 + "/24", "dev", "eth0")
            ip(lan, "-4", "route", "add", "default", "via", "10.77.7.1")
            # Match the UDR underlay: an IPv4 default and a separate IPv6
            # default. Neither test network has any external connectivity.
            ip(r, "-4", "route", "add", "default", "via", "10.77.6.2")
            for addr in CFG["ips"]:
                ip(srv, "addr", "add", addr + "/24", "dev", "eth0")
            ip(srv, "-4", "route", "add", "10.77.7.0/24", "via", "10.77.6.1")
            ip(srv, "addr", "add", SITE4 + "/32", "dev", "lo")
            run(*ns(r, "sysctl", "-qw", "net.ipv4.ip_forward=1"))
            run(*ns(r, "sysctl", "-qw", "net.ipv6.conf.all.forwarding=1"))
            (root / "xray").symlink_to(Path(os.environ["XRAY_BIN"]).resolve(strict=True))
            config.save(root / "server.json", dict(log=dict(loglevel="warning"),
                        inbounds=[dict(listen="0.0.0.0", port=12443, protocol="vless",
                                       settings=dict(clients=[dict(id=ID)], decryption="none"))],
                        outbounds=[dict(protocol="freedom")]))
            run("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
                "-subj", "/CN=one.one.one.one", "-addext", "subjectAltName=DNS:one.one.one.one",
                "-keyout", str(root / "key.pem"), "-out", str(root / "cert.pem"))
            jobs.append(subprocess.Popen(ns(srv, str(root / "xray"), "run", "-c", str(root / "server.json"))))
            echo = subprocess.Popen(ns(srv, PY, SCRIPT, "site", tmp), stdout=subprocess.PIPE, text=True)
            jobs.append(echo)
            assert select.select([echo.stdout], [], [], 5)[0] and echo.stdout.readline().strip() == "ready"
            for source in ("fd02:7::11", "fd02:7::10"):
                baseline = run(*ns(lan, PY, SCRIPT, "client", source))
                assert baseline == "WAN", ("unfiltered baseline", baseline, source)
            print("Initial IPv6 forwarding verified before starting the controller", flush=True)
            subprocess.run(ns(r, PY, SCRIPT, "vpn", tmp, lan, wg, teleport), check=True, timeout=60)
            subprocess.run(ns(r, PY, SCRIPT, "scenario", tmp, lan), check=True, timeout=180)
        finally:
            for job in jobs:
                job.terminate()
                try:
                    job.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    job.kill()
                    job.wait()
            for space in reversed(spaces):
                subprocess.run(["ip", "netns", "del", space], capture_output=True, timeout=4)
            for dev in links:
                subprocess.run(["ip", "link", "del", dev], capture_output=True, timeout=4)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        main()
    elif sys.argv[1] == "site":
        site(Path(sys.argv[2]))
    elif sys.argv[1] == "client":
        client(sys.argv[2])
    elif sys.argv[1] == "vpn":
        vpn_clients(Path(sys.argv[2]), *sys.argv[3:])
    elif sys.argv[1] == "scenario":
        scenario(Path(sys.argv[2]), sys.argv[3])
