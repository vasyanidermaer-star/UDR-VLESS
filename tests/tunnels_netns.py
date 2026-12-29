"""Real transports, real TUNs and a cross-protocol role swap, in two disposable namespaces."""

import contextlib
import hashlib
import json
import os
import select
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import connections_netns as lab
from connections_netns import EDGE, PORT, TUN_DEST, ip, later
from test_connections import USER

from vless import chain, config, connection_agent, core, monitor, pbr, tool_control
from vless import connection_engine as engine
from vless import connections as db
from vless import tunnel_library as library
from vless import tunnel_link as link
from vless import tunnel_switch as switch

WAN = "eth9"
ROUTE = dict(rail="wgclt4", table=180, mark="0x2800/0xff00", wan=WAN)
PORTS = {"vless": 20000, "socks5": 41000, "http": 41001, "https": 41002}


def line(pipe):
    assert select.select([pipe], [], [], 20)[0], "integration peer timed out"
    msg = pipe.readline()
    assert msg.startswith(b"{"), "integration peer failed to start"
    return json.loads(msg)


@contextlib.contextmanager
def https(base, address=TUN_DEST):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/cdn-cgi/trace":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ip=11.11.11.1\n")
                return
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(base / "test.crt", base / "test.key")
    with ThreadingHTTPServer((address, 443), Handler) as server:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        helper = threading.Thread(target=server.serve_forever, daemon=True)
        helper.start()
        try:
            yield
        finally:
            server.shutdown()
            helper.join(2)


def peer(base):
    assert os.geteuid() == 0
    assert os.stat("/proc/self/ns/net").st_ino != os.stat("/proc/1/ns/net").st_ino
    assert not ip("-4", "route", "show", "table", "all", "default").strip()
    assert [dev["ifname"] for dev in json.loads(ip("-j", "link"))] == ["lo"]
    print("{}", flush=True)
    assert sys.stdin.buffer.readline() == b"ready\n"
    ip("link", "set", "lo", "up")
    ip("link", "set", "lab0", "up")
    ip("addr", "add", EDGE + "/31", "dev", "lab0")
    ip("addr", "add", TUN_DEST + "/32", "dev", "lo")
    # Local-only substitute for the worker's reachability endpoint.
    ip("addr", "add", "1.1.1.1/32", "dev", "lo")
    lab.ECHO = TUN_DEST
    peer_conf = []
    for proto, port in PORTS.items():
        settings = {"accounts": [{"user": "unit", "pass": "local-secret"}]}
        if proto == "vless":
            settings = {"clients": [{"id": USER}], "decryption": "none"}
        if proto == "socks5":
            settings.update(auth="password", udp=True, ip=EDGE)
        inbound = dict(
            listen=EDGE,
            port=port,
            protocol={"socks5": "socks", "https": "http"}.get(proto, proto),
            settings=settings,
        )
        if proto in ("vless", "https"):
            files = dict(certificateFile=str(base / "test.crt"), keyFile=str(base / "test.key"))
            inbound["streamSettings"] = dict(network="tcp", security="tls", tlsSettings=dict(certificates=[files]))
        peer_conf.append(inbound)
    server = dict(log=dict(loglevel="none"), inbounds=peer_conf, outbounds=[dict(protocol="freedom")])
    with lab.echo(), https(base), https(base, "1.1.1.1"), lab.process(base, "lab.json", server):
        for port in PORTS.values():
            later(lambda: lab.socket_ready((EDGE, port)))
        with subprocess.Popen(
            [os.environ["CONNECT_TEST"], "-test.run=^TestIsolatedTunnelPeers$"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            cwd=base,
            env=dict(os.environ, UDR_TUNNEL_LAB="isolated"),
        ) as child:
            try:
                payload = line(child.stdout)
                print(json.dumps(payload), flush=True)
                sys.stdin.buffer.readline()
            finally:
                child.stdin.close()
                assert child.wait(10) == 0


@contextlib.contextmanager
def isolated(base):
    assert os.geteuid() == 0
    assert os.stat("/proc/self/ns/net").st_ino != os.stat("/proc/1/ns/net").st_ino, "unshare -n required"
    assert os.stat("/proc/self/ns/mnt").st_ino != os.stat("/proc/1/ns/mnt").st_ino, "unshare -m required"
    assert [dev["ifname"] for dev in json.loads(ip("-j", "link"))] == ["lo"], "no uplinks allowed"
    assert not ip("-4", "route", "show", "table", "all", "default").strip()
    ip("link", "set", "lo", "up")
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=lab.invalid",
            "-addext",
            "subjectAltName=IP:" + EDGE + ",IP:" + TUN_DEST + ",IP:1.1.1.1",
            "-keyout",
            str(base / "test.key"),
            "-out",
            str(base / "test.crt"),
        ],
        capture_output=True,
        check=True,
        timeout=12,
    )
    der = subprocess.check_output(["openssl", "x509", "-in", str(base / "test.crt"), "-outform", "DER"], timeout=5)
    with subprocess.Popen(
        ["unshare", "-n", sys.executable, "-B", __file__, "--peer", str(base)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    ) as child:
        try:
            assert line(child.stdout) == {}
            ip("link", "add", WAN, "type", "veth", "peer", "name", "lab0")
            ip("link", "set", "lab0", "netns", str(child.pid))
            ip("addr", "add", "11.11.11.0/31", "dev", WAN)
            ip("link", "set", WAN, "up")
            child.stdin.write(b"ready\n")
            child.stdin.flush()
            fixtures = line(child.stdout)
            for proto, port in PORTS.items():
                if proto == "vless":
                    fixtures[proto] = (
                        f"vless://{USER}@{EDGE}:{port}?security=tls&type=tcp&encryption=none&pcs="
                        + hashlib.sha256(der).hexdigest()
                    )
                else:
                    fixtures[proto] = f"{proto}://unit:local-secret@{EDGE}:{port}"
            yield fixtures
        finally:
            child.stdin.close()
            assert child.wait(18) == 0, "peer exited unsuccessfully"


def drive(dev, kind):
    ip("route", "replace", TUN_DEST + "/32", "dev", dev)
    for protocol in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        if protocol == socket.SOCK_DGRAM and kind in ("https", "http"):
            continue
        with socket.socket(type=protocol) as conn:
            data = os.urandom(320)
            conn.settimeout(8)
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode() + b"\0")
            conn.connect((TUN_DEST, PORT))
            conn.sendall(data)
            assert conn.recv(1024) == data, kind + " data mismatch"
    ip("route", "del", TUN_DEST + "/32", "dev", dev)
    print("PASS", dev, kind, "TCP" if kind in ("http", "https") else "TCP and UDP")


def failover(base, runtime, cfg, tunnels):
    """Apply the production route selector and confirm real HTTPS on each selected transport."""
    names = tuple(tunnels)
    selector = monitor.Failover()
    tls = ssl.create_default_context(cafile=str(base / "test.crt"))
    url = "https://" + TUN_DEST + "/"

    def marked(name):
        with socket.socket() as sock:
            sock.settimeout(7)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, int(cfg["mark"].split("/")[0], 16))
            if not name:
                assert sock.connect_ex((TUN_DEST, 443)) != 0
                return
            sock.connect((TUN_DEST, 443))
            assert sock.getsockname()[0] == tunnels[name].address
            with tls.wrap_socket(sock, server_hostname=TUN_DEST) as client:
                client.sendall(b"GET / HTTP/1.1\r\nHost: 11.11.11.3\r\nConnection: close\r\n\r\n")
                assert client.recv(256).startswith(b"HTTP/1.0 204")

    def cycle():
        measured = {name: monitor.probe_result(name) for name in names}
        delays = {n: sample[0] for n, sample in measured.items()}
        selector.choose(delays, time.monotonic(), recover=0)
        active, ok, problem = monitor.apply_route(cfg, selector, delays)
        assert ok, problem
        guard = pbr.kill_switch(cfg, active, names)
        assert guard is True
        config.save(
            runtime / "state.json",
            dict(
                stamp=time.monotonic(),
                active=active,
                kill_switch=guard,
                pbr_ok=ok,
                latency=delays,
                pids={n: t.child.pid for n, t in tunnels.items()},
                generation=(base / "config.json").stat().st_mtime_ns,
            ),
        )
        print("PASS HTTPS probes and verified guard", active, measured)
        return active, delays

    ip("rule", "add", "pref", "201", "fwmark", cfg["mark"], "table", str(cfg["table"]))
    for index, name in enumerate(names):
        ip("route", "add", TUN_DEST + "/32", "dev", name, "src", tunnels[name].address, "metric", str(10 + index))

    def gate(proto, port, add):
        subprocess.run(
            [
                "iptables",
                "-I" if add else "-D",
                "OUTPUT",
                "-o",
                WAN,
                "-d",
                EDGE,
                "-p",
                proto,
                "--dport",
                str(port),
                "-j",
                "REJECT",
            ],
            check=True,
            timeout=5,
        )

    with (
        patch.object(monitor.health, "targets", return_value=(url,)),
        patch.object(monitor, "_tls", return_value=tls),
    ):
        try:
            active, delays = cycle()
            assert active == names[0] and None not in delays.values()
            assert library.view(base, runtime)["trial"]["ready"]
            marked(names[0])
            gate("tcp", PORTS["vless"], True)
            try:
                for _ in range(monitor.FAILS):
                    active, delays = cycle()
                    assert delays[names[0]] is None and delays[names[1]] is not None
                assert active == names[1]
                marked(names[1])
                assert not library.view(base, runtime)["trial"]["ready"]
                print("PASS marked traffic moved from VLESS to Hysteria 2")
                gate("udp", 443, True)
                try:
                    for _ in range(monitor.FAILS):
                        active, delays = cycle()
                    assert not active and not any(delays.values())
                    assert "blackhole default" in ip("-4", "route", "show", "table", str(cfg["table"]))
                    marked(None)
                    print("PASS loss of both transports blocks marked traffic")
                finally:
                    gate("udp", 443, False)
            finally:
                gate("tcp", PORTS["vless"], False)
            for _ in range(5):
                active, delays = cycle()
                if active == names[0] and None not in delays.values():
                    break
            assert active == names[0] and None not in delays.values()
            marked(active)
            print("PASS return to the primary after recovery")
        finally:
            pbr.cleanup(cfg, names)
            ip("rule", "del", "pref", "201")


def validate(base, runtime, fixtures):
    assert engine.ready(base)
    files = [
        (proto + (".conf" if "wireguard" == proto or "amneziawg" == proto else ".txt"), row.encode())
        for proto, row in fixtures.items()
    ]
    draft = db.preview(base, files, flat=True)
    assert db.finish(base, "cli", draft["token"], True)["added"] == len(fixtures)
    assert not db.get(base)["groups"]
    config.save(base / "config.json", ROUTE)
    items = {r["type"]: r for r in db.get(base)["items"]}
    assert set(items) == set(fixtures)
    initial = ip("-4", "route", "show", "table", "all")
    rules = ip("-4", "rule", "show")
    with patch.object(config, "BASE", base), patch.object(config, "RUN", runtime):
        stop = threading.Event()
        agent = threading.Thread(target=tool_control.serve, args=(stop, runtime), daemon=True)
        deadline = threading.Thread(target=connection_agent._watchdog, args=(stop, base), daemon=True)
        agent.start()
        try:
            # bind() publishes the socket path before listen(). Wait for an
            # actual reply and verify that a missing rollback worker is visible.
            later(lambda: tool_control.request("tunnel-watchdog", {}, runtime=runtime) == {"ok": False})
            deadline.start()
            later(lambda: tool_control.request("tunnel-watchdog", {}, runtime=runtime)["ok"])
            rev = library.view(base, runtime)["rev"]
            for kind, item in items.items():
                proof = tool_control.request("verify-tunnel", dict(id=item["id"], rev=rev), runtime=runtime)
                assert proof.get("ok") and proof["exit"] == EDGE and proof["ms"] > 0, (kind, proof)
                assert ip("-4", "route", "show", "table", "all") == initial
                assert ip("-4", "rule", "show") == rules
                assert config.read(base / "config.json", {}) == ROUTE
                print("PASS agent test without assignment", kind)
        finally:
            stop.set()
            agent.join(4)
            if deadline.ident is not None:
                deadline.join(4)
            assert not deadline.is_alive() and not agent.is_alive()

    def assign(**choices):
        rev = library.view(base, runtime)["rev"]
        info = switch.perform(base, runtime, rev, choices)
        result = switch.perform(base, runtime, rev, choices, review=lambda current: info == current)
        cfg = config.read(base / "config.json", {})
        rendered = chain.render(cfg, cfg["ips"], chain.names("primary", cfg))
        return result["trial"]["id"], rendered

    def reset(token):
        assert not switch.finish(base, runtime, token, False)["confirmed"]
        assert config.read(base / "config.json", {}) == ROUTE
        assert ip("-4", "rule", "show") == rules
        assert ip("-4", "route", "show", "table", "all") == initial
        assert not list(runtime.glob("vl*.json"))

    # Two independent real clients. Swap the roles without restarting either one.
    pairs = [("hysteria2", "amneziawg"), ("wireguard", "socks5"), ("http", "https"), ("vless", "hysteria2")]
    for main, backup in pairs:
        print("TEST", main, backup)
        nonce, rendered = assign(main=items[main]["id"], backup=items[backup]["id"])
        stage = base / "stage"
        if not stage.exists():
            stage.mkdir(mode=0o700)
            (stage / "app").symlink_to(base / "app")
            shutil.copy2(base / "xray", stage / "xray")
        chain.check(stage, "primary", config.read(base / "config.json", {}), transport_store=db.get(base))
        assert not (stage / db.FILE).exists()
        tunnels = {}
        try:
            for dev, spec in rendered.items():
                tunnels[dev] = tun = monitor.Tunnel(dev, runtime)
                if not tun.ensure(spec, defer=True):
                    assert tun.ensure(spec)
                assert tun.received(spec) is not None
                if "transport" in spec:
                    worker = tun._transport
                    assert worker.alive
                    if link.parse(spec["transport"]["link"])["type"] == "WireGuard":
                        try:
                            link.launch(base, runtime, spec)
                        except (core.LockBusy, ValueError):
                            pass
                        else:
                            raise AssertionError("duplicate WG key was accepted")
                    for child in (tun.child, worker.child):
                        cmd = Path("/proc", str(child.pid), "cmdline").read_bytes()
                        assert b"fake:secret" not in cmd and b"local-secret" not in cmd and b"PrivateKey" not in cmd
            assert ip("-4", "rule", "show") == rules
            for dev, kind in zip(tunnels, (main, backup)):
                drive(dev, kind)
            cfg = config.read(base / "config.json", {})
            swapped = chain.exchanged(cfg, "main", "backup")
            same = chain.render(swapped, swapped["ips"], chain.names("primary", swapped))
            assert rendered == same
            previous = {dev: tun.child.pid for dev, tun in tunnels.items()}
            for dev, spec in same.items():
                assert tunnels[dev].ensure(spec)
                assert tunnels[dev].child.pid == previous[dev]
            print("PASS role reversal without changing either Xray PID")
            if main == "vless":
                failover(base, runtime, cfg, tunnels)
            if main == "wireguard":
                dev = next(iter(tunnels))
                tun = tunnels[dev]
                tun._transport.child.terminate()
                tun._transport.child.wait(5)
                assert tun.received(rendered[dev]) is None
                assert tun.ensure(rendered[dev])
                drive(dev, main)
                print("PASS recovery from an exited transport process")
        finally:
            for tun in tunnels.values():
                tun.close()
        reset(nonce)
    print("PASS seven transports, no residual routes, rules, interfaces or public proxy ports")


def main():
    if len(sys.argv) > 1:
        assert len(sys.argv) == 3 and sys.argv[1] == "--peer"
        peer(Path(sys.argv[2]))
        return
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        runtime = base / "run"
        runtime.mkdir(mode=0o700)
        (base / "app" / "vless").mkdir(parents=True, mode=0o700)
        shutil.copy2("SHA256SUMS", base / "app")
        kind = engine.BINARY[engine.platform.machine()]
        shutil.copy2(Path("vless") / ("connect-" + kind), base / "app" / "vless")
        shutil.copy2(os.environ["XRAY_BIN"], base / "xray")

        # Add trust for the HTTPS fixture only to this test's outgoing workers.
        popen = subprocess.Popen

        def private_ca(*args, **kwargs):
            if "env" in kwargs and kwargs["env"].get("GOMEMLIMIT"):
                kwargs["env"] = dict(kwargs["env"], SSL_CERT_FILE=str(base / "test.crt"))
            return popen(*args, **kwargs)

        with (
            isolated(base) as fixtures,
            patch.object(monitor, "BASE", base),
            patch.object(subprocess, "Popen", private_ca),
            patch.object(db, "inventory", return_value=dict(wans=[WAN])),
            patch.object(pbr, "detect", return_value=ROUTE),
        ):
            validate(base, runtime, fixtures)


if __name__ == "__main__":
    main()
