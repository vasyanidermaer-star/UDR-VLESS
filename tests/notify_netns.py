"""Real curl to a directly connected private destination. No host network changes."""
import base64
import hashlib
import http.server
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vless import config, notify

HOST = "notify.example"
PEER = "192.168.28.2"
SCRIPT = str(Path(__file__).resolve())


class Receiver(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def handle(self):
        try:
            super().handle()
        except (BrokenPipeError, ConnectionResetError):
            # curl closes the TLS socket before HTTP when the key is wrong.
            if self.server.server_port != 8643 or self.server.delivered != 1 or getattr(self, "command", None):
                raise

    def do_POST(self):
        data = self.rfile.read(int(self.headers["Content-Length"]))
        if self.server.server_port == 8643:
            assert self.headers["Host"] == HOST + ":8643"
            assert self.headers["X-Test"] == "private"
            assert self.path == "/receive"
            assert json.loads(data)["text"] == "Local fixture"
        else:
            assert self.headers["Host"] == HOST + ":8080" and self.path == "/topic"
            assert self.headers["Priority"] == "3" and self.headers["Tags"] == "info"
            assert self.headers["Title"] == "UDR-VLESS - INFO" and b"Local fixture" in data
            assert not (self.headers["X-Test"] or self.headers["Authorization"])
        self.server.delivered += 1
        self.send_response(204)
        self.end_headers()


def serve():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("cert", "key")
    with http.server.HTTPServer((PEER, 8643), Receiver) as server, http.server.HTTPServer((PEER, 8080), Receiver) as plain:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.timeout = plain.timeout = 45
        server.delivered = plain.delivered = 0
        print("ready", flush=True)
        for _ in range(3):
            server.handle_request()
        plain.handle_request()
        assert server.delivered == 2 and plain.delivered == 1


def client():
    root = Path.cwd()
    os.environ["CURL_CA_BUNDLE"] = str(root / "cert")
    config.save(root / "config.json", {"wan": "wan0"})
    fields = dict(url=f"https://{HOST}:8643/receive", lan_ip=PEER, wan=False, daily=False, weekly=False,
                  header="X-Test", value="private")
    der = subprocess.run(["openssl", "pkey", "-in", "key", "-pubout", "-outform", "DER"],
                         timeout=5, capture_output=True, check=True).stdout
    key = base64.b64encode(hashlib.sha256(der).digest()).decode()
    topic = dict(url=f"http://{HOST}:8080/topic", lan_ip=PEER, lan_http=True, wan=False, token="", daily=False, weekly=False)
    for kind, params, expected in (("webhook", fields, "ok"), ("webhook", dict(fields, lan_spki="A"*43+"="), "network"),
                                    ("webhook", dict(fields, lan_spki=key), "ok"), ("ntfy", topic, "ok"),
                                    ("ntfy", topic, "unavailable")):
        if expected == "unavailable":
            # A conflicting route must not select the WAN or a different device.
            subprocess.run(["ip", "route", "add", "blackhole", PEER + "/32"], check=True, timeout=5)
        else:
            notify.configure(kind, params, root)
        assert notify.enqueue("info", "test", "Local fixture", base=root, target=kind)
        assert notify.send_one(root, root, int(time.time()))
        status = notify.status(root)
        row = status["targets"][kind]
        assert row["local"] and row["outcome"] == expected, row
        assert row["pending"] == int(expected != "ok")
        assert PEER not in str(status) and HOST not in str(status) and key not in str(status)
        os.environ.pop("CURL_CA_BUNDLE", None)
    print("Verified HTTPS on private LAN port, pinned host, no DNS, and queue on route failure.")
    print("Verified exact SPKI with a private certificate, wrong key refused before POST, opt-in anonymous LAN HTTP and ntfy headers.")


def run():
    token = secrets.token_hex(4)
    spaces = []
    sender, sink = token + "a", token + "b"
    def ip(*args):
        subprocess.run(["ip", *args], check=True, timeout=10)
    try:
        for ns in (sender, sink):
            ip("netns", "add", ns)
            spaces.append(ns)
            ip("-n", ns, "link", "set", "lo", "up")
        ip("-n", sender, "link", "add", "br28", "type", "veth", "peer", "name", "eth0", "netns", sink)
        for ns, name, addr in ((sender, "br28", "192.168.28.1"), (sink, "eth0", PEER)):
            ip("-n", ns, "link", "set", name, "up")
            ip("-n", ns, "addr", "add", addr + "/24", "dev", name)
        with tempfile.TemporaryDirectory() as work:
            subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
                            "-subj", "/CN=" + HOST, "-addext", "subjectAltName=DNS:" + HOST,
                            "-keyout", "key", "-out", "cert"], cwd=work, capture_output=True, check=True, timeout=45)
            job = subprocess.Popen(["ip", "netns", "exec", sink, sys.executable, SCRIPT, "serve"],
                                   stdout=subprocess.PIPE, text=True, cwd=work)
            try:
                assert job.stdout.readline().strip() == "ready"
                subprocess.run(["ip", "netns", "exec", sender, sys.executable, SCRIPT, "client"],
                               cwd=work, timeout=45, check=True)
                assert job.wait(timeout=5) == 0
            finally:
                if job.poll() is None:
                    job.terminate()
                    job.wait(timeout=5)
    finally:
        for ns in reversed(spaces):
            subprocess.run(["ip", "netns", "del", ns], timeout=5, check=True)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        run()
    else:
        {"serve": serve, "client": client}[sys.argv[1]]()
