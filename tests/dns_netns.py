"""Root-only isolated Linux network integration. No traffic leaves test namespaces."""
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import os
from pathlib import Path
import secrets
import select
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vless import dnswire as wire

SCRIPT = str(Path(__file__).resolve())
PYTHON = sys.executable
MAIN_ANSWER, BACKUP_ANSWER, WAN_ANSWER, LOCAL_ANSWER = "8.8.4.4", "8.8.8.8", "192.0.2.33", "192.0.2.44"


def command(*args, capture=False, timeout=15):
    return subprocess.run(list(args), check=True, text=True, timeout=timeout,
                          stdout=subprocess.PIPE if capture else None,
                          stderr=subprocess.PIPE if capture else None).stdout


def query(name="example.com"):
    return (b"\x42\xab" + struct.pack("!5H", 0x0100, 1, 0, 0, 0)
            + b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
            + b"\0" + struct.pack("!HH", 1, 1))


def reply(msg, address):
    _, end = wire.question(msg)
    return (msg[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + msg[12:end]
            + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 120, 4)
            + ipaddress.IPv4Address(address).packed)


def server(address, marker, port):
    class UDP(socketserver.BaseRequestHandler):
        def handle(self):
            msg, sock = self.request
            sock.sendto(reply(msg, marker), self.client_address)
    class TCP(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(3)
            size = struct.unpack("!H", wire.exact(self.request, 2))[0]
            raw = reply(wire.exact(self.request, size), marker)
            self.request.sendall(struct.pack("!H", len(raw)) + raw)
    with socketserver.UDPServer((address, port), UDP) as udp, socketserver.TCPServer((address, port), TCP) as tcp:
        thread = threading.Thread(target=udp.serve_forever, daemon=True)
        thread.start()
        print("READY", flush=True)
        tcp.serve_forever()


def client(address, source, proto, port, domain, slow, sport):
    msg = query(domain)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM) as sock:
            sock.settimeout(8 if slow else 2)
            if source != "-":
                sock.bind((source, sport))
            sock.connect((address, port))
            if proto == "udp":
                sock.sendall(msg)
                answer = sock.recv(65535)
            else:
                sock.sendall(struct.pack("!H", len(msg)) + msg)
                size = struct.unpack("!H", wire.exact(sock, 2))[0]
                answer = wire.exact(sock, size)
            flags = wire.validate_answer(msg, answer)
            print("SERVFAIL" if flags & 15 == 2 else str(ipaddress.IPv4Address(answer[-4:])))
    except (OSError, ValueError):
        print("TIMEOUT")


def router(client_ns, cert=None):
    from vless import cloud_dns, dns, pbr
    if cert:
        os.environ["SSL_CERT_FILE"] = cert
    scratch = tempfile.TemporaryDirectory()
    cloud_dns.RUN = Path(scratch.name)
    manager = dns.Manager()
    cfg = dict(wan="wan0", mark="0x1234/0xffffffff", table=179,
               dns=dict(router=True, intercept=True, block_dot=True, clients="10.77.0.10",
                        mode="udp", primary="203.0.113.53", secondary="203.0.113.53"))
    def apply(active):
        manager.reconcile(cfg, active, [])
        state = manager.status()
        if state["error"]:
            raise AssertionError(state)
    def ask(ns, expected, source="-", protocol="udp", address="192.0.2.53", port=53, name="example.com",
            *, slow=False, sport=0):
        prefix = ["ip", "netns", "exec", ns] if ns else []
        got = command(*prefix, PYTHON, SCRIPT, "client", address, source, protocol,
                      str(port), name, "slow" if slow else "normal", str(sport),
                      capture=True, timeout=14 if slow else 8).strip()
        if got != expected:
            print("DNS status at failure:", manager.status(), flush=True)
            for table, chain in (("nat","OUTPUT"),("nat","PREROUTING"),("filter","INPUT"),("filter","OUTPUT")):
                print(command("iptables","-t",table,"-nvL",chain,capture=True), flush=True)
            print(command("ss","-lunpt",capture=True), flush=True)
        assert got == expected, (ns, source, protocol, port, name, got, expected)
    try:
        # Exercise real redirected packets, including TCP framing. Both arrive
        # before the first route, and must get an answer only from the chosen TUN.
        manager.reconcile(cfg, None, [], preparing=True)
        with ThreadPoolExecutor(max_workers=2) as visitors:
            tasks = [visitors.submit(ask, client_ns, MAIN_ANSWER, "10.77.0.10", slow=True),
                     visitors.submit(ask, None, MAIN_ANSWER, "-", "tcp", slow=True)]
            deadline = time.monotonic() + 5
            while manager.status()["waited"] < 2 and time.monotonic() < deadline:
                time.sleep(.01)
            assert manager.status()["waited"] == 2 and not any(t.done() for t in tasks), manager.status()
            # Emulate a slower router, beyond the normal route-change window.
            time.sleep(dns.ACTIVATION_WAIT + .5)
            assert not any(t.done() for t in tasks), manager.status()
            apply("vlmain")
            for task in tasks:
                task.result(5)
        assert manager.status()["resumed"] == 2 and manager.status()["failed"] == 0
        assert manager.status()["wait_max_ms"] >= 2900 and manager.status()["startup_ms"] >= 2900
        print("Startup UDP and TCP questions released through the confirmed TUN",
              manager.status()["startup_ms"], "ms", flush=True)
        assert manager.status()["listeners"] == ["br7", "lo"]
        # Inspect actual iptables -S output with both rule owners active.
        # Neither should replace already correct rules on the next tick.
        pbr._firewall(cfg, "vlmain")
        apply("vlmain")
        def forward():
            return command("iptables", "-t", "mangle", "-S", "FORWARD", capture=True)
        before = forward()
        assert before.index(dns.TAG) < before.index("TCPMSS"), before
        pbr._firewall(cfg, "vlmain")
        assert forward() == before
        apply("vlmain")
        assert forward() == before
        pbr._firewall(cfg, None, remove=True)
        print("DNS and PBR share mangle/FORWARD without replacing rules", flush=True)
        ask(client_ns, MAIN_ANSWER, "10.77.0.10")
        ask(client_ns, MAIN_ANSWER, "10.77.0.10", "tcp")
        ask(client_ns, WAN_ANSWER, "10.77.0.11")
        ask(client_ns, LOCAL_ANSWER, "10.77.0.10", address="10.77.0.1")
        ask(None, MAIN_ANSWER)
        ask(None, MAIN_ANSWER, protocol="tcp")
        ask(client_ns, "TIMEOUT", "10.77.0.10", port=853)
        ask(client_ns, WAN_ANSWER, "10.77.0.11", port=853)
        print("Scoped UDP/TCP interception, local DNS preservation, router OUTPUT and DoT block OK", flush=True)
        reused_udp(manager, cfg, apply, ask, client_ns)
        ask(client_ns, MAIN_ANSWER, "10.77.0.10", sport=26057)
        mac = command("ip","-n",client_ns,"-o","link","show","eth0",capture=True).split("link/ether ")[1].split()[0]
        cfg["dns"]["mac_exempt"] = True
        for choice in ("vpn", "direct"):
            cfg["routing"] = {"devices": mac + " " + choice + "\n02:11:22:33:44:55 vpn"}
            apply("vlmain")
            ask(client_ns, WAN_ANSWER, "10.77.0.10", sport=26057)
            ask(client_ns, WAN_ANSWER, "10.77.0.10", "tcp")
            ask(client_ns, "TIMEOUT", "10.77.0.10", port=853)
        cfg["routing"] = {"devices": "02:11:22:33:44:55 direct"}
        apply("vlmain")
        ask(client_ns, MAIN_ANSWER, "10.77.0.10", sport=26057)
        cfg["dns"]["mac_exempt"] = False
        print("MAC bypass for explicit VPN and direct devices, no DoT bypass: OK", flush=True)
        apply("vlbackup")
        ask(client_ns, BACKUP_ANSWER, "10.77.0.10")
        ask(None, BACKUP_ANSWER)
        apply(None)
        ask(client_ns, "SERVFAIL", "10.77.0.10")
        ask(None, "SERVFAIL")
        ask(client_ns, WAN_ANSWER, "10.77.0.11")
        print("Active channel switch and no WAN fallback for selected DNS OK", flush=True)
        if cert:
            doh_network(manager, cfg, apply, ask, client_ns)
        cfg["dns"].update(cloud=True, cloud_ip="203.0.113.53")
        apply("vlmain")
        ask(None, MAIN_ANSWER, name="www.ui.com")
        command("ipset", "test", dns.UISET, MAIN_ANSWER)
        # Verify learned destinations have a mark and fail-closed output
        # guard; the namespace has no public internet route.
        assert dns.UISET in command("iptables", "-t", "mangle", "-S", "OUTPUT", capture=True)
        assert dns.UISET in command("iptables", "-t", "filter", "-S", "OUTPUT", capture=True)
        print("UniFi cloud DNS answer learned in kernel ipset; mark and guard installed", flush=True)
        cfg["dns"]["cloud_domains"] = "other.example"
        apply("vlmain")
        current = dns._cloud_set(dns.normalized(cfg["dns"]))
        assert current != dns.UISET
        assert dns.UISET not in command("ipset", "list", "-n", capture=True).splitlines()
        assert MAIN_ANSWER not in command("ipset", "list", current, capture=True)
        ask(None, MAIN_ANSWER, name="www.other.example")
        command("ipset", "test", current, MAIN_ANSWER)
        print("Changing cloud domains retires old addresses and learns fresh answers", flush=True)
        cfg["dns"].update(cloud=False, intercept_target="router")
        apply("vlmain")
        ask(client_ns, LOCAL_ANSWER, "10.77.0.10")
        assert manager.status()["listeners"] == ["lo"]
        print("Original dnsmasq interception target OK", flush=True)
        if shutil.which("dnsmasq"):
            separate_cloud(manager, cfg, ask)
        cfg["dns"] = {}
        apply(None)
        ask(client_ns, WAN_ANSWER, "10.77.0.10")
        ask(None, WAN_ANSWER)
        for key in dns.CHAINS:
            tool, table, chain = key
            assert dns.TAG not in command(tool, "-t", table, "-S", chain, capture=True)
        assert not dns._cloud_sets()
        print("Disable restores original DNS path and removes only project rules", flush=True)
    finally:
        manager.close()
        dns.cleanup()
        scratch.cleanup()


def reused_udp(manager, cfg, apply, ask, ns):
    """Reuse the same source ports across policy changes, even on a busy gateway."""
    from unittest.mock import patch

    client, other, gateway = "10.77.0.10", "10.77.0.11", "10.77.0.1"
    def lan(answer):
        ask(ns, answer, client, sport=26053)
    def router(answer):
        ask(None, answer, "192.0.2.1", sport=26054)
    def original(port):
        return command("conntrack", "-L", "-f", "ipv4", "-p", "udp",
                       "--orig-port-src", str(port), "--orig-port-dst", "53", capture=True)

    d = cfg["dns"]
    apply("vlmain")
    lan(MAIN_ANSWER)
    ask(ns, WAN_ANSWER, other, sport=26055)
    ask(ns, LOCAL_ANSWER, client, address=gateway, sport=26056)
    router(MAIN_ANSWER)
    count = manager.status()["udp_refreshed"]
    d.update(intercept_target="router")
    apply("vlmain")
    assert manager.status()["udp_refreshed"] > count
    assert not original(26053) and all(original(p) for p in (26054, 26055, 26056))
    lan(LOCAL_ANSWER)
    d.update(intercept_target="proxy")
    with patch("vless.dns_flows._run", side_effect=FileNotFoundError):
        apply("vlmain")
        assert manager.status()["udp_refresh_incomplete"]
        lan("TIMEOUT")  # old dnsmasq redirect must not answer for a proxy client
        ask(ns, LOCAL_ANSWER, client, address=gateway, sport=26056)
    apply("vlmain")
    assert not manager.status()["udp_refresh_incomplete"]
    lan(MAIN_ANSWER)
    # Exercise both UDR OUTPUT and LAN PREROUTING, including a real WAN SNAT.
    snat = ["POSTROUTING", "-s", client, "-o", "wan0", "-p", "udp", "--dport", "53", "-j", "MASQUERADE"]
    command("iptables", "-t", "nat", "-A", *snat)
    try:
        router(MAIN_ANSWER)
        d.update(intercept=False, router=False)
        apply("vlmain")
        lan(WAN_ANSWER)
        router(WAN_ANSWER)
        assert "dst=192.0.2.1 sport=53" in original(26053)
        d.update(intercept=True, router=True)
        apply("vlmain")
        lan(MAIN_ANSWER)
        router(MAIN_ANSWER)
        d["clients"] = other
        apply("vlmain")
        lan(WAN_ANSWER)
        ask(ns, MAIN_ANSWER, other, sport=26055)
        d["clients"] = client
        apply("vlmain")
        lan(MAIN_ANSWER)
        ask(ns, WAN_ANSWER, other, sport=26055)
    finally:
        command("iptables", "-t", "nat", "-D", *snat)
    count = manager.status()["udp_refreshed"]
    apply("vlbackup")
    lan(BACKUP_ANSWER)
    apply("vlmain")
    assert manager.status()["udp_refreshed"] == count
    print("Fixed UDP ports follow proxy, dnsmasq, off, WAN SNAT, LAN scope and router OUTPUT. "
          "Missing conntrack fails closed. Unaffected flows preserved.", flush=True)


def doh_network(manager, cfg, apply, ask, client_ns):
    """Both physical channels reach the same resolver IP via different interfaces."""
    previous = cfg["dns"]
    baseline = manager.status()
    cfg["dns"] = dict(previous, mode="doh", primary_host="resolver.example", secondary_host="dns.quad9.net")
    try:
        # The primary explicitly rejects these questions. The configured
        # secondary must answer on the same TUN and reuse that connection.
        for active, answer in (("vlmain", MAIN_ANSWER), ("vlbackup", BACKUP_ANSWER)):
            apply(active)
            ask(client_ns, answer, "10.77.0.10", name="fallback.example")
            ask(client_ns, answer, "10.77.0.10", "tcp", name="fallback.example")
            ask(None, answer, name="fallback.example")
            state = manager.status()
            assert state["doh_http2"] == 3 and state["doh_http2_reused"] == 2, state
        state = manager.status()
        assert state["recovered"] == baseline["recovered"] + 6, state
        assert state["failed"] == baseline["failed"], state
        # An explicit HTTP/1.1 refusal on a custom primary permits one
        # protocol upgrade, not a change of resolver.
        ask(None, BACKUP_ANSWER, name="ordinary.example")
        assert manager.status()["recovered"] == state["recovered"]
        assert manager.status()["doh_http2"] == 4
        ask(None, "SERVFAIL", name="reject.example")
        assert manager.status()["failures"]["doh_http"] == baseline["failures"]["doh_http"] + 1
        apply(None)
        ask(client_ns, "SERVFAIL", "10.77.0.10", name="fallback.example")
        assert manager.status()["doh_idle"] == 0
        print("DoH HTTP/2: bound main/backup, real UDP/TCP and router failover, reuse, fail-closed OK", flush=True)

        # The primary accepts TLS but then stays silent. Allow the full 3s
        # transport deadline only on the two intentionally slow requests.
        cfg["dns"]["doh_backoff"] = True
        apply("vlmain")
        before = manager.status()
        for proto in ("udp", "tcp"):
            ask(client_ns, MAIN_ANSWER, "10.77.0.10", proto, name="silent.example", slow=True)
        slow = manager.status()
        assert slow["doh_paused"] == 1 and slow["recovered"] == before["recovered"] + 2, slow
        for proto in ("udp", "tcp"):
            ask(client_ns, MAIN_ANSWER, "10.77.0.10", proto, name="silent.example")
        fast = manager.status()
        assert fast["doh_pauses"] == before["doh_pauses"] + 1 and fast["doh_backup_answers"] == 2, fast
        assert fast["recovered"] == slow["recovered"] and fast["failed"] == before["failed"], fast
        apply(None)
        ask(client_ns, "SERVFAIL", "10.77.0.10", name="silent.example")
        assert manager.status()["doh_paused"] == 0
        print("Silent DoH primary: two timeouts, fast UDP/TCP via the same TUN and fail-closed on loss OK", flush=True)
    finally:
        cfg["dns"] = previous


def selected_doh(cert):
    """Use synthetic monitor files, real interfaces, TLS and three independent request logs."""
    from test_links import MAIN, WS
    from vless import config, diagnostics, profiles
    os.environ["SSL_CERT_FILE"] = cert
    trace = Path(cert).parent
    with tempfile.TemporaryDirectory() as work:
        config.BASE = root = Path(work)
        config.RUN = run = root / "run"
        for slot in ("1", "2"):
            (run / ("profile-" + slot)).mkdir(parents=True)
        dns = dict(mode="doh", router=True, primary="203.0.113.53", secondary="203.0.113.53",
                   primary_host="dns.quad9.net", secondary_host="dns.quad9.net")
        owner = dict(main=MAIN, backup=WS, dns=dns)
        config.save(root / "config.json", owner)
        config.save(root / profiles.REGISTRY, {"1": dict(main=WS, backup=MAIN, enabled=True),
                                               "2": dict(shared=["backup", "main"], enabled=True)})
        owner_generation = (root / "config.json").stat().st_mtime_ns
        generation = (root / profiles.REGISTRY).stat().st_mtime_ns
        # The test process stands in for Xray in the monitor PID check.
        devices = {"vlmain": os.getpid(), "vlbackup": os.getpid()}
        def refresh():
            state = dict(stamp=time.monotonic(), pbr_ok=True, kill_switch=True)
            config.save(run / "state.json", dict(state, active="vlmain", pids=devices,
                         dns={"active":"vlmain"}, generation=owner_generation))
            config.save(run / "profile-1/state.json", dict(state, active="vlr1m",
                         pids={"vlr1b":os.getpid()}, generation=generation))
            config.save(run / "profile-2/state.json", dict(state, active="vlmain", pids=devices,
                         generation=generation, shared=True, shared_order=["backup", "main"],
                         owner_generation=owner_generation))

        def counts():
            result = {}
            for role in ("main", "backup", "second"):
                path = trace / role
                rows = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
                result[role] = sum(row[0] == 2 and row[3] == "translate" for row in rows)
            return result

        for slot, role, name, server in (("1", "backup", "vlr1b", "second"),
                                         ("2", "main", "vlbackup", "backup"),
                                         ("primary", "main", "vlmain", "main")):
            refresh()
            expected = counts()
            expected[server] += 9
            result = diagnostics.doh_test(profile=slot, role=role)
            assert result["ok"] and result["tested"] == name and result["active"] == "vlmain", result
            assert result["profile_active"] == (slot == "primary") and result["secondary"] is None, result
            assert counts() == expected, (counts(), expected)
        print("DoH selection: separate standby, shared owner and main each received exactly 9 HTTP/2 requests", flush=True)


def separate_cloud(manager, cfg, ask):
    from vless import cloud_dns, dns
    folder = cloud_dns.RUN / "dnsmasq.dns.conf.d"
    folder.mkdir(mode=0o755)
    procs = []
    def launch():
        child = subprocess.Popen(["dnsmasq", "--no-daemon", "--no-hosts", "--no-resolv", "--bind-interfaces",
                                  "--listen-address=127.0.0.1", "--port=18553", "--cache-size=0", "--user=root",
                                  "--group=root", "--conf-file=/dev/null", "--conf-dir=" + str(folder),
                                  "--server=192.0.2.53"])
        procs.append(child)
        (cloud_dns.RUN / "dnsmasq-main.pid").write_text(str(child.pid))
        for _ in range(80):
            assert child.poll() is None
            try:
                socket.create_connection(("127.0.0.1",18553),timeout=.1).close()
                return
            except OSError:
                time.sleep(.05)
        raise AssertionError("test dnsmasq unavailable")
    def retire():
        procs[-1].terminate()
        procs[-1].wait(timeout=4)
    try:
        launch()
        cfg["dns"] = dict(cloud=True, mode="udp", cloud_ip="203.0.113.53",
                          primary="203.0.113.53", secondary="203.0.113.53")
        manager.reconcile(cfg, "vlmain", [])
        assert manager.status()["error"] == cloud_dns.PENDING, manager.status()
        retire()
        launch()
        manager.reconcile(cfg, "vlmain", [])
        assert not manager.status()["error"], manager.status()
        for proto in ("udp","tcp"):
            ask(None, WAN_ANSWER, protocol=proto, address="127.0.0.1", port=18553, name="notui.com")
            ask(None, MAIN_ANSWER, protocol=proto, address="127.0.0.1", port=18553, name="www.ui.com")
        ask(None, WAN_ANSWER, address="192.0.2.53")
        command("ipset", "test", dns.UISET, MAIN_ANSWER)
        manager.reconcile(cfg, None, [])
        ask(None, "SERVFAIL", address="127.0.0.1", port=18553, name="www.ui.com")
        ask(None, WAN_ANSWER, address="127.0.0.1", port=18553, name="other.example")
        cfg["dns"] = {}
        manager.reconcile(cfg, None, [])
        assert not (folder / cloud_dns.NAME).exists()
        retire()
        launch()
        manager.reconcile(cfg, None, [])
        assert not manager.status()["error"], manager.status()
        ask(None, WAN_ANSWER, address="127.0.0.1", port=18553, name="www.ui.com")
        print("Selective UniFi DNS with a real dnsmasq, ordinary DNS, fail-closed, cleanup: OK", flush=True)
    finally:
        if procs and procs[-1].poll() is None:
            retire()


def run():
    token = secrets.token_hex(3)
    r, c, m, b, w, s = ["uv-" + token + "-" + x for x in "rcmbws"]
    processes, interfaces, namespaces = [], [], []
    def ns(ns, *args):
        return command("ip", "netns", "exec", ns, *args)
    def ip(ns, *args):
        return command("ip", "-n", ns, *args)
    def link(ns1, name1, address1, ns2, name2, address2, n):
        a, z = "uv" + token + str(n) + "a", "uv" + token + str(n) + "b"
        interfaces.extend([a, z])
        command("ip", "link", "add", a, "type", "veth", "peer", "name", z)
        command("ip", "link", "set", a, "netns", ns1)
        command("ip", "link", "set", z, "netns", ns2)
        for space, old, name, address in ((ns1,a,name1,address1),(ns2,z,name2,address2)):
            ip(space, "link", "set", old, "name", name)
            ip(space, "addr", "add", address, "dev", name)
            ip(space, "link", "set", name, "up")
            ns(space, "sysctl", "-qw", "net.ipv4.conf.%s.rp_filter=0" % name)
    def expect(proc, line, label):
        processes.append(proc)
        ready, _, _ = select.select([proc.stdout], [], [], 12)
        response = proc.stdout.readline().strip() if ready else "startup timed out"
        if response != line:
            if proc.poll() is not None:
                response += " " + proc.stdout.read(1024)
            raise RuntimeError(f"{label} fixture did not start: {response[:1100]}")

    def start(space, address, marker, port=53):
        proc = subprocess.Popen(["ip", "netns", "exec", space, PYTHON, SCRIPT, "server",
                                 address, marker, str(port)], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True)
        expect(proc, "READY", "DNS")

    def start_doh(folder):
        cert, key = folder / "cert", folder / "key"
        command("openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=dns.quad9.net", "-addext", "subjectAltName=DNS:dns.quad9.net,DNS:resolver.example",
                "-keyout", str(key), "-out", str(cert), capture=True)
        command("ip", "netns", "add", s)
        namespaces.append(s)
        ip(s, "link", "set", "lo", "up")
        link(r,"vlr1b","198.18.253.4/32",s,"eth0","203.0.113.53/32",5)
        ip(r,"route","add","203.0.113.53/32","dev","vlr1b","scope","link","metric","15")
        ip(s,"route","add","198.18.253.4/32","dev","eth0","scope","link")
        for space, role in ((m, "main"), (b, "backup"), (s, "second")):
            fixture = str(Path(SCRIPT).with_name("doh_fixture.mjs"))
            proc = subprocess.Popen(["ip", "netns", "exec", space, "node", fixture, str(cert), str(key),
                                     str(folder / role), role], stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True)
            expect(proc, "443", "DoH")
        return str(cert)
    try:
        for space in (r,c,m,b,w):
            command("ip", "netns", "add", space)
            namespaces.append(space)
            ip(space, "link", "set", "lo", "up")
            ns(space, "sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0")
        link(r,"br7","10.77.0.1/24",c,"eth0","10.77.0.10/24",1)
        ip(c,"addr","add","10.77.0.11/24","dev","eth0")
        link(r,"vlmain","198.18.253.1/32",m,"eth0","203.0.113.53/32",2)
        link(r,"vlbackup","198.18.253.2/32",b,"eth0","203.0.113.53/32",3)
        link(r,"wan0","192.0.2.1/24",w,"eth0","192.0.2.53/24",4)
        ns(r,"sysctl","-qw","net.ipv4.ip_forward=1")
        ip(c,"route","add","default","via","10.77.0.1")
        ip(r,"route","add","default","via","192.0.2.53")
        ip(w,"route","add","10.77.0.0/24","via","192.0.2.1")
        ip(r,"route","add","203.0.113.53/32","dev","vlmain","scope","link","metric","5")
        ip(r,"route","add","203.0.113.53/32","dev","vlbackup","scope","link","metric","10")
        ip(m,"route","add","198.18.253.1/32","dev","eth0","scope","link")
        ip(b,"route","add","198.18.253.2/32","dev","eth0","scope","link")
        start(m,"203.0.113.53",MAIN_ANSWER)
        start(b,"203.0.113.53",BACKUP_ANSWER)
        start(w,"192.0.2.53",WAN_ANSWER)
        start(w,"192.0.2.53",WAN_ANSWER,853)
        start(r,"10.77.0.1",LOCAL_ANSWER)
        with tempfile.TemporaryDirectory() as folder:
            tls = [start_doh(Path(folder))] if shutil.which("node") and shutil.which("openssl") else []
            command("ip","netns","exec",r,PYTHON,SCRIPT,"router",c,*tls,timeout=200)
            if tls:
                command("ip","netns","exec",r,PYTHON,SCRIPT,"selected",*tls,timeout=75)
    finally:
        for proc in processes:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        for space in reversed(namespaces):
            subprocess.run(["ip","netns","del",space],capture_output=True,timeout=5)
        for iface in interfaces:
            subprocess.run(["ip","link","del",iface],capture_output=True,timeout=5)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        if os.geteuid() != 0:
            sys.exit("Run this isolated integration test as root.")
        run()
    elif sys.argv[1] == "server":
        server(sys.argv[2], sys.argv[3], int(sys.argv[4]))
    elif sys.argv[1] == "client":
        client(sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]), sys.argv[6], sys.argv[7] == "slow", int(sys.argv[8]))
    elif sys.argv[1] == "router":
        router(*sys.argv[2:])
    elif sys.argv[1] == "selected":
        selected_doh(sys.argv[2])
