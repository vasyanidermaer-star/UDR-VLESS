"""Integration test for the actual Linux helpers. Run with unshare -n, no external NIC."""

import contextlib
import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from test_connections import AWG, CONF, PIN, SERVER, URI, USER, VLESS

from vless import adapters, config
from vless import connection_engine as engine
from vless import connection_import as reader
from vless import connections as db

# These addresses exist only on the fresh namespace loopback. Nothing is routed externally.
EDGE = "11.11.11.1"
ECHO = "11.11.11.2"
TUN_DEST = "11.11.11.3"
PORT = 9012
IP = shutil.which("ip")


def ip(*args):
    return subprocess.check_output([IP, *args], text=True, timeout=4)


def topology():
    assert os.geteuid() == 0
    assert os.stat("/proc/self/ns/net").st_ino != os.stat("/proc/1/ns/net").st_ino, "unshare -n required"
    devices = json.loads(ip("-j", "link"))
    assert any(d["ifname"] == "lo" for d in devices)
    assert not any(d["ifname"] != "lo" and "UP" in d["flags"] for d in devices), "no uplinks allowed"
    for family in ("-4", "-6"):
        assert not ip(family, "route", "show", "table", "all", "default").strip(), "no default route allowed"
    ip("link", "set", "lo", "up")
    for addr in [EDGE, ECHO]:
        ip("addr", "add", addr + "/32", "dev", "lo")


def later(check, seconds=6):
    stop = time.monotonic() + seconds
    while time.monotonic() < stop:
        try:
            if check():
                return
        except (OSError, ValueError):
            pass
        time.sleep(0.05)
    raise AssertionError("startup timeout")


def socket_ready(address):
    with socket.create_connection(address, timeout=0.2):
        return True


@contextlib.contextmanager
def echo():
    stop = threading.Event()

    def serve(s, udp):
        s.settimeout(0.2)
        while not stop.is_set():
            try:
                if udp:
                    data, addr = s.recvfrom(1024)
                    s.sendto(data, addr)
                else:
                    conn, _ = s.accept()
                    with conn:
                        conn.settimeout(4)
                        data = conn.recv(1024)
                        if data:
                            conn.sendall(data)
            except OSError:
                continue

    with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
        tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        for s in (tcp, udp):
            s.bind((ECHO, PORT))
        tcp.listen(10)
        threads = [threading.Thread(target=serve, args=(s, s is udp), daemon=True) for s in (tcp, udp)]
        for t in threads:
            t.start()
        try:
            yield
        finally:
            stop.set()
            for t in threads:
                t.join(1)


@contextlib.contextmanager
def process(base, filename, data):
    path = base / filename
    config.save(path, data)
    cmd = [str(base / "xray"), "run", "-c", str(path)]
    subprocess.run([*cmd, "-test"], timeout=8, check=True, stdout=subprocess.DEVNULL)
    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    try:
        yield p
        assert p.poll() is None
    finally:
        engine._stop(p)
        path.unlink()


def verify_bridge(bridge, udp, dest=ECHO, port=PORT):
    def take(n):
        raw = s.recv(n, socket.MSG_WAITALL)
        assert len(raw) == n
        return raw

    with socket.create_connection(("127.0.0.1", bridge["port"]), timeout=5) as s:
        s.sendall(b"\x05\x01\x02")
        assert take(2) == b"\x05\x02"
        auth = [bridge[k].encode() for k in ("user", "password")]
        s.sendall(b"\x01" + b"".join(bytes([len(a)]) + a for a in auth))
        assert take(2) == b"\x01\x00"
        addr = b"\x01" + socket.inet_aton(dest) + struct.pack("!H", port)
        s.sendall(b"\x05\x03\x00\x01" + bytes(6) if udp else b"\x05\x01\x00" + addr)
        assert take(4) == b"\x05\x00\x00\x01"
        target = socket.inet_ntoa(take(4)), int.from_bytes(take(2), "big")
        payload = os.urandom(96)
        if udp:
            with socket.socket(type=socket.SOCK_DGRAM) as relay:
                relay.settimeout(5)
                relay.sendto(bytes(3) + addr + payload, target)
                assert relay.recv(4096) == bytes(3) + addr + payload
        else:
            s.sendall(payload)
            assert take(len(payload)) == payload


def test_tun(base, rail, bridge):
    data = config.render(rail, [EDGE])["vlmain"]
    with process(base, "tun.json", engine.tun_render(data, bridge)):
        later(lambda: socket.if_nametoindex("vlmain"))
        ip("addr", "add", "198.18.253.1/32", "dev", "vlmain")
        ip("link", "set", "vlmain", "up")
        ip("route", "add", TUN_DEST + "/32", "dev", "vlmain")
        for typ in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            payload = os.urandom(256)
            with socket.socket(type=typ) as s:
                s.settimeout(8)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"vlmain\0")
                s.connect((TUN_DEST, PORT))
                s.sendall(payload)
                assert s.recv(512) == payload
    print("PASS existing Xray TUN -> authenticated group bridge -> Xray VLESS -> echo TCP + UDP")


def test_engine(base, runtime):
    assert engine.ready(base), "incorrect worker manifest or permissions"
    from vless import nexus

    if nexus.binary(base).exists():
        assert engine.ready(base, "nexus")
    group = dict(bridge=engine.ephemeral(), ports=[], interval=0, dns=db.DEFAULT_DNS)
    yaml = "server: test.example.net:443\nauth: 'fixture'\ntls:\n  insecure: true\n  pinSHA256: '" + PIN + "'\n"
    profiles, counts = reader.read([("lab.yaml", yaml.encode())], engine.binary(base))
    assert counts["types"] == {"hysteria2": 1}
    cases = [profiles[0], adapters.uri(URI), adapters.wireguard(CONF), adapters.wireguard(AWG)]
    for p in cases:
        args, companion = engine.render(p, group, "lo", resolve=lambda _: EDGE)
        assert companion is None
        engine.check_worker(base, args)
    print("PASS official HY2 YAML and URI, WG and AWG rendered and checked by Linux worker")
    original = ip("-4", "route", "show", "table", "all")
    rules = ip("-4", "rule", "show")
    for p in cases[2:]:
        worker = engine.Worker(base, runtime, dict(p, id="test"), group, "lo", resolve=lambda _: EDGE)
        try:
            assert worker.alive
            assert ip("-4", "route", "show", "table", "all") == original
            assert ip("-4", "rule", "show") == rules
        finally:
            worker.close()
    print("PASS WG/AWG full-tunnel AllowedIPs keep host routes and rules unchanged")
    standby = engine.Worker(base, runtime, db.DIRECT, group, "lo", standby=True)
    try:
        assert standby.ready.wait(18)
        assert standby.status.get("ok") is False
    finally:
        standby.close()
    print("PASS standby detects unavailable external network")
    with echo():
        direct = engine.Worker(base, runtime, db.DIRECT, group, "lo")
        try:
            for udp in (False, True):
                verify_bridge(group["bridge"], udp)
        finally:
            direct.close()
        print("PASS direct bridge TCP + UDP on loopback only")
        key, crt = str(base / "local.key"), str(base / "local.crt")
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
                "/CN=" + SERVER,
                "-addext",
                "subjectAltName=DNS:" + SERVER,
                "-keyout",
                key,
                "-out",
                crt,
            ],
            check=True,
            capture_output=True,
            timeout=10,
        )
        der = subprocess.check_output(["openssl", "x509", "-in", crt, "-outform", "DER"], timeout=5)
        tls = {
            "security": "tls",
            "network": "tcp",
            "tlsSettings": {"certificates": [{"keyFile": key, "certificateFile": crt}]},
        }
        server = {
            "log": {"loglevel": "none"},
            "inbounds": [
                {
                    "listen": EDGE,
                    "port": 20000,
                    "protocol": "vless",
                    "streamSettings": tls,
                    "settings": {"clients": [{"id": USER}], "decryption": "none"},
                }
            ],
            "outbounds": [{"protocol": "freedom", "settings": {"redirect": ECHO + ":" + str(PORT)}}],
        }
        with process(base, "server.json", server):
            later(lambda: socket_ready((EDGE, 20000)))
            uri = VLESS + "&pcs=" + hashlib.sha256(der).hexdigest()
            item = dict(adapters.vless_uri(uri), id="session")
            worker = engine.Worker(base, runtime, item, group, "lo", resolve=lambda _: EDGE)
            try:
                for udp in (False, True):
                    verify_bridge(group["bridge"], udp)
                print("PASS authenticated SOCKS -> actual VLESS TCP + UDP")
                for proc in (worker.child, worker.xray):
                    raw = Path("/proc", str(proc.pid), "cmdline").read_bytes()
                    assert USER.encode() not in raw and group["bridge"]["password"].encode() not in raw
                test_tun(base, dict(wan="lo", rail="wgclt1", single=True, main=uri), group["bridge"])
            finally:
                worker.close()
    assert ip("-4", "rule", "show") == rules
    assert not list(runtime.glob("connection-*"))


def main():
    topology()
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        runtime = base / "runtime"
        runtime.mkdir(mode=0o700)
        app = Path.cwd()
        (base / "app").mkdir(mode=0o700)
        (base / "app" / "vless").mkdir(mode=0o700)
        shutil.copy2(app / "SHA256SUMS", base / "app")
        for path in (app / "vless").iterdir():
            if path.name.startswith(("nexus-", "connect-")) and path.name.endswith(
                engine.BINARY[engine.platform.machine()]
            ):
                shutil.copy2(path, base / "app" / "vless" / path.name)
        shutil.copy2(os.environ["XRAY_BIN"], base / "xray")
        test_engine(base, runtime)


if __name__ == "__main__":
    main()
