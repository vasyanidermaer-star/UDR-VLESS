"""Black-box exit and DNS probes using only local services inside a fresh network namespace."""

import contextlib
import hashlib
import ipaddress
import json
import os
import selectors
import signal
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from vless import connection_engine as engine
from vless import connections as catalog

V4 = "1.1.1.1"
V6 = "2606:4700:4700::1111"
PROVIDERS = [V4, "8.8.8.8", "9.9.9.9", V6]
RESOLVERS = ["cloudflare-dns.com", "dns.google", "dns.quad9.net"]
DNS_NAMES = ["example.org", "www.cloudflare.com", *RESOLVERS]
SIM_EXIT = "8.8.4.4"
seen = []
scenario = "success"


def isolate():
    if os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        raise RuntimeError("Run in a new network namespace using unshare -n")

    def ip(*args):
        return subprocess.check_output(["ip", *args], text=True)

    for row in json.loads(ip("-j", "link")):
        if row["ifname"] != "lo" and "UP" in row["flags"]:
            raise RuntimeError("The test namespace must have no uplinks")
    for flag in ("-4", "-6"):
        if ip(flag, "route", "show", "table", "all", "default").strip():
            raise RuntimeError("Default route detected")
    ip("link", "set", "lo", "up")
    for addr in PROVIDERS:
        ip("addr", "add", addr + ("/128" if ":" in addr else "/32"), "dev", "lo")


def response(wire, mode):
    if len(wire) < 17 or len(wire) > 4096:
        raise ValueError("Invalid fixture request")
    end = wire.index(b"\x00", 12) + 1
    question = wire[12 : end + 4]
    kind, cls = struct.unpack("!HH", wire[end : end + 4])
    if kind not in (1, 28) or cls != 1:
        raise ValueError("Unsupported fixture question")
    seen.append((mode, kind))
    ip = ipaddress.ip_address(V6 if kind == 28 else V4).packed
    answer = b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 30, len(ip)) + ip
    return wire[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0) + question + answer


class DNSDatagram(socketserver.BaseRequestHandler):
    def handle(self):
        data, s = self.request
        s.sendto(response(data, "udp"), self.client_address)


class DNSStream(socketserver.StreamRequestHandler):
    def handle(self):
        size = struct.unpack("!H", self.rfile.read(2))[0]
        data = response(self.rfile.read(size), "dot" if isinstance(self.request, ssl.SSLSocket) else "tcp")
        self.wfile.write(struct.pack("!H", len(data)) + data)


class HTTPS(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, code, body, mime="text/plain", location=None):
        self.send_response(code)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Type", mime)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_POST(self):
        if self.path != "/dns-query":
            return self.send(404, b"")
        if scenario == "fallback" and self.headers["Host"] == RESOLVERS[0]:
            return self.send(503, b"")
        data = self.rfile.read(int(self.headers["Content-Length"]))
        self.send(200, response(data, self.headers["Host"]), "application/dns-message")

    def do_GET(self):
        if self.path == "/wait":
            time.sleep(10)
            return
        if self.path == "/trace":
            return self.send(200, b"ip=" + SIM_EXIT.encode() + b"\n")
        if scenario in ("timeout", "redirect", "denied"):
            path = {"timeout": "/wait", "redirect": "/trace", "denied": "https://127.0.0.1/blocked"}[scenario]
            return self.send(302, b"", location=path)
        if scenario == "challenge":
            return self.send(200, b"Verify you are human. CAPTCHA")
        if scenario == "invalid":
            return self.send(200, b"Login required")
        if self.headers["Host"] == "example.org":
            return self.send(200, b"<h1>Example Domain</h1>", "text/html")
        self.send(200, b"ip=" + SIM_EXIT.encode() + b"\n")


def tls_fixture(folder):
    key, cert = folder / "key.pem", folder / "test.crt"
    names = ",".join(["DNS:" + s for s in DNS_NAMES] + ["IP:" + s for s in PROVIDERS])
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-x509",
            "-days",
            "1",
            "-subj",
            "/CN=UDR-isolated-fixture",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-addext",
            "subjectAltName=" + names,
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=18,
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    return ctx, cert


@contextlib.contextmanager
def servers(folder):
    ctx, cert = tls_fixture(folder)
    with contextlib.ExitStack() as stack:

        def serve(parent, addr, port, handler, tls=False):
            cls = type(
                "Loopback",
                (parent,),
                dict(address_family=socket.AF_INET6 if ":" in addr else socket.AF_INET, daemon_threads=True),
            )
            service = stack.enter_context(cls((addr, port), handler))
            if tls:
                service.socket = ctx.wrap_socket(service.socket, server_side=True)
            threading.Thread(target=service.serve_forever, args=(0.04,), daemon=True).start()
            stack.callback(service.shutdown)

        for addr in [V4, V6]:
            serve(socketserver.ThreadingUDPServer, addr, 53, DNSDatagram)
            serve(socketserver.ThreadingTCPServer, addr, 53, DNSStream)
        for addr in [V4, "8.8.8.8", V6]:
            serve(ThreadingHTTPServer, addr, 443, HTTPS, True)
        for addr in (V4, "9.9.9.9"):
            serve(socketserver.ThreadingTCPServer, addr, 853, DNSStream, True)
        yield cert


def run(cert, mode="cloudflare", family="auto", *, short=False, case="success", fallback=""):
    global scenario
    scenario = case
    seen.clear()
    profile = dict(
        ports=[],
        bridge=engine.ephemeral(),
        interval=0,
        dns=dict(catalog.DEFAULT_DNS, mode=mode, family=family, fallback=fallback),
    )
    conf, _ = engine.render(catalog.DIRECT, profile, "lo", standby=short)
    binary = Path.cwd() / "vless" / engine.binary(Path.cwd()).name
    checksum = hashlib.sha256(binary.read_bytes()).hexdigest()
    assert checksum + "  vless/" + binary.name in Path("SHA256SUMS").read_text("ascii").splitlines()
    # One synthetic trust anchor for this child only. Do not edit the OS trust store.
    env = dict(
        PATH="/usr/sbin:/usr/bin:/sbin:/bin", SSL_CERT_FILE=str(cert), SSL_CERT_DIR=str(cert.parent / "empty")
    )
    cmd = [str(binary), "probe" if short else "run"]
    with subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stdin=subprocess.PIPE, bufsize=0) as child:
        try:
            child.stdin.write(json.dumps(conf).encode())
            child.stdin.close()
            deadline = time.monotonic() + 26
            with selectors.DefaultSelector() as selector:
                selector.register(child.stdout, selectors.EVENT_READ)
                requested = False
                while time.monotonic() < deadline:
                    if not selector.select(1):
                        continue
                    data = child.stdout.readline(32769)
                    if not data:
                        raise RuntimeError("Probe stopped without a response")
                    report = json.loads(data)
                    if short:
                        return report
                    if not requested:
                        child.send_signal(signal.SIGUSR1)
                        requested = True
                    if report.get("probe"):
                        return report["probe"]
            raise RuntimeError("Probe timeout")
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(3)
                except subprocess.TimeoutExpired:
                    child.kill()


def main():
    isolate()
    with tempfile.TemporaryDirectory() as tmp, servers(Path(tmp)) as cert:
        for mode, expected, family in (
            ("cloudflare", RESOLVERS[0], "v4"),
            ("google", RESOLVERS[1], "auto"),
            ("dot", "dot", "auto"),
            ("quad9", "dot", "auto"),
            ("cloudflare", RESOLVERS[0], "v6"),
            ("cloudflare", RESOLVERS[1], "prefer4"),
        ):
            case = "fallback" if family == "prefer4" else "success"
            data = run(cert, mode, family, case=case, fallback="google" if case == "fallback" else "")
            stages = data["stages"]
            assert data["ok"] and data["exit"] == SIM_EXIT and data["ms"] > 0
            kind = 28 if family == "v6" else 1
            assert (expected, kind) in seen, (mode, family, seen, stages)
            for key in (
                "ip_tcp",
                "ip_tls",
                "dns_udp",
                "dns_tcp",
                "name",
                "page",
                "socks5",
                "socks5h",
                "socks_udp",
                "socks5_port",
                "socks5_greeting",
                "socks5_auth",
                "socks5_connect",
                "socks_udp_associate",
            ):
                assert stages.get(key) == "ok", (key, mode, family, stages)
            assert stages["egress"] == "lo" and int(stages["interface_mtu"]) > 0
            print("PASS exit, DNS, MTU, HTTPS and SOCKS5/5h", mode, family, case, flush=True)
        for case, expected in (
            ("challenge", "challenge"),
            ("invalid", "unexpected"),
            ("redirect", "ok"),
            ("denied", "redirect_failed"),
            ("timeout", "redirect_timeout"),
        ):
            data = run(cert, short=True, case=case)
            stages = data["stages"]
            assert stages["ip"] == expected and data["ok"] == (expected == "ok"), (case, stages)
            if case in ("redirect", "denied", "timeout"):
                assert stages["ip_redirect_1"] == "302"
            print("PASS HTTP", case, expected, flush=True)


if __name__ == "__main__":
    main()
