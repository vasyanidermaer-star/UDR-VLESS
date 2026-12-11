"""Installer proxy regression tests; never modify /data or systemd."""
import http.server
import os
from pathlib import Path
import select
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "install.sh"
PREFIX = SCRIPT.read_text().split('\nparse_proxy "$@"\n', 1)[0]
BODY = b"installer archive test\n"


def clean_env(**extra):
    env = {k: v for k, v in os.environ.items()
           if not k.lower().endswith("_proxy") and k != "UDR_VLESS_PROXY"}
    env.update(extra)
    return env


def run_prefix(script, *args, env=None, timeout=30):
    return subprocess.run(["bash", "-c", PREFIX + "\n" + script, "installer-test", *args],
                          env=env or clean_env(), capture_output=True, timeout=timeout)


@unittest.skipUnless(shutil.which("bash") and shutil.which("curl"), "bash and curl needed")
class InstallerProxy(unittest.TestCase):
    def test_proxy_removed_from_setup_args(self):
        cmd = 'parse_proxy "$@"; printf "%s\\n" "$INSTALL_PROXY" "\x24{INSTALL_ARGS[@]}"'
        r = run_prefix(cmd, "--web", "192.168.84.1", "--socks5", "127.0.0.1:1078", "--port", "4444",
                       env=clean_env(UDR_VLESS_PROXY="socks5h://192.0.2.1:9999"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.decode().splitlines(),
                         ["socks5h://127.0.0.1:1078", "--web", "192.168.84.1", "--port", "4444"])
        r = run_prefix(cmd, "--proxy=socks5://127.0.0.1:1080", "--update")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.decode().splitlines(), ["socks5://127.0.0.1:1080", "--update"])
        r = run_prefix(cmd, "--update", env=clean_env(UDR_VLESS_PROXY="socks5h://localhost:1080"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.decode().splitlines(), ["socks5h://localhost:1080", "--update"])
        r = run_prefix(cmd, "--update")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.decode().splitlines(), ["", "--update"])

    def test_bad_arguments_rejected_before_install(self):
        for args in (["--socks5"], ["--proxy", "--update"],
                     ["--proxy", "http://127.0.0.1:1080"], ["--proxy="],
                     ["--proxy", "socks5h://"], ["--socks5", "x:1080", "--socks5", "y:1080"]):
            with self.subTest(args=args):
                r = subprocess.run(["bash", str(SCRIPT), *args, "--help"],
                                   env=clean_env(), capture_output=True, timeout=5)
                self.assertNotEqual(r.returncode, 0)
        r = subprocess.run(["bash", str(SCRIPT), "--proxy", "socks5h://127.0.0.1:1080", "--help"],
                           env=clean_env(), capture_output=True, timeout=5)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(b"--socks5", r.stdout)

    @unittest.skipUnless(shutil.which("openssl"), "TLS test needs openssl")
    def test_https_redirect_via_socks5h(self):
        # The SOCKS5 listener resolves two fictitious DNS names exclusively
        # on the proxy side, and forwards only the known local test port.
        with tempfile.TemporaryDirectory() as tmp:
            cert, key = Path(tmp) / "cert.pem", Path(tmp) / "key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", "/CN=source.invalid", "-addext",
                            "subjectAltName=DNS:source.invalid,DNS:release.invalid",
                            "-keyout", str(key), "-out", str(cert)],
                           check=True, capture_output=True, timeout=10)
            requests = []

            class Origin(http.server.BaseHTTPRequestHandler):
                def log_message(self, *args):
                    pass

                def do_GET(self):
                    if self.path == "/start":
                        self.send_response(302)
                        self.send_header("Location", "https://release.invalid:%d/payload" %
                                         self.server.server_port)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                    elif self.path == "/payload":
                        self.send_response(200)
                        self.send_header("Content-Length", str(len(BODY)))
                        self.end_headers()
                        self.wfile.write(BODY)
                    else:
                        self.send_error(404)

            class Socks(socketserver.BaseRequestHandler):
                def exact(self, count):
                    buf = b""
                    while len(buf) < count:
                        part = self.request.recv(count - len(buf))
                        if not part:
                            raise OSError("closed")
                        buf += part
                    return buf

                def handle(self):
                    self.request.settimeout(8)
                    try:
                        version, count = self.exact(2)
                        methods = self.exact(count)
                        if version != 5 or 0 not in methods:
                            return
                        self.request.sendall(b"\x05\x00")
                        if self.exact(4) != b"\x05\x01\x00\x03":
                            return
                        host = self.exact(self.exact(1)[0]).decode("ascii")
                        port = struct.unpack("!H", self.exact(2))[0]
                        requests.append((host, port))
                        if host not in ("source.invalid", "release.invalid") or port != origin.server_port:
                            return
                        with socket.create_connection(("127.0.0.1", port), timeout=5) as upstream:
                            self.request.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
                            while True:
                                readable, _, _ = select.select([self.request, upstream], [], [], 8)
                                if not readable:
                                    return
                                for src in readable:
                                    chunk = src.recv(65536)
                                    if not chunk:
                                        return
                                    (upstream if src is self.request else self.request).sendall(chunk)
                    except (OSError, UnicodeError):
                        return

            class Proxy(socketserver.ThreadingTCPServer):
                daemon_threads = True

            with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin) as origin:
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.load_cert_chain(cert, key)
                origin.socket = tls.wrap_socket(origin.socket, server_side=True)
                with Proxy(("127.0.0.1", 0), Socks) as proxy:
                    threads = [threading.Thread(target=server.serve_forever, daemon=True)
                               for server in (origin, proxy)]
                    for thread in threads:
                        thread.start()
                    output = Path(tmp) / "download"
                    try:
                        result = run_prefix('parse_proxy "$1" "$2"; download "$3" "$4"',
                                            "--socks5", "127.0.0.1:%d" % proxy.server_address[1],
                                            "https://source.invalid:%d/start" % origin.server_port,
                                            str(output), env=clean_env(CURL_CA_BUNDLE=str(cert),
                                                                       NO_PROXY="*", no_proxy="*",
                                                                       https_proxy="http://127.0.0.1:1"))
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(output.read_bytes(), BODY)
                        self.assertEqual(requests, [("source.invalid", origin.server_port),
                                                    ("release.invalid", origin.server_port)])
                    finally:
                        for server in (proxy, origin):
                            server.shutdown()
                        for thread in threads:
                            thread.join(timeout=3)
