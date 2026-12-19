"""Real curl, TLS and redirect handling in a namespace with only a loopback."""
import base64
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vless import subscriptions as feeds


ADDRESS = "9.9.9.9"
NODE = b"vless://11111111-2222-3333-4444-555555555555@exit.example:443?security=tls#NL"
BODY = base64.b64encode(NODE)


class Source(BaseHTTPRequestHandler):
    def handle(self):
        try:
            super().handle()
        except (BrokenPipeError, ConnectionResetError):
            # A rejected certificate can close TLS before the first request.
            pass

    def log_message(self, *_):
        pass

    def do_GET(self):
        self.server.requests.append((self.path, self.headers.get("User-Agent"), self.headers.get("Referer")))
        routes = {"/feed?token=sample": "/next", "/next": self.server.target + "/ok",
                  "/local": "https://127.0.0.1/secret", "/plain": "http://feed.invalid/secret",
                  "/loop": "/loop", "/foreign": "https://other.invalid:" + str(self.server.server_port) + "/ok"}
        if self.path in routes:
            self.send_response(307 if self.path == "/next" else 302)
            self.send_header("Location", routes[self.path])
            payload = NODE
        elif self.path == "/big":
            self.send_response(200)
            self.send_header("Content-Length", str(feeds.MAX_BYTES + 1))
            payload = b""
        else:
            self.send_response({"/ok": 200, "/auth": 401, "/denied": 403}.get(self.path, 503))
            payload = BODY
        if payload:
            self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if payload:
            self.wfile.write(payload)


def scenario():
    # A globally routable test address is local to this isolated namespace.
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    subprocess.run(["ip", "addr", "add", ADDRESS + "/32", "dev", "lo"], check=True)
    assert not subprocess.check_output(["ip", "route", "show", "default"])
    with tempfile.TemporaryDirectory() as work, HTTPServer((ADDRESS, 0), Source) as server:
        cert, key = str(Path(work) / "cert.pem"), str(Path(work) / "key.pem")
        subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-x509", "-nodes", "-days", "1",
                        "-subj", "/CN=feed.invalid", "-addext", "subjectAltName=DNS:feed.invalid,DNS:cdn.invalid",
                        "-keyout", key, "-out", cert], check=True, capture_output=True, timeout=45)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.requests = []
        server.target = "https://cdn.invalid:" + str(server.server_port)
        source = "https://feed.invalid:" + str(server.server_port)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with (patch.dict(os.environ, {"CURL_CA_BUNDLE": cert}),
                  patch.object(feeds.routelists, "resolve_public", return_value=ADDRESS) as resolve):
                def fetch(path):
                    return feeds.fetch(source + path, None, "direct", compat=feeds.COMPAT)
                assert fetch("/feed?token=sample") == BODY
                assert [call.args[0] for call in resolve.call_args_list] == ["feed.invalid", "feed.invalid", "cdn.invalid"]
                assert server.requests == [(path, feeds.USER_AGENT, None)
                                           for path in ("/feed?token=sample", "/next", "/ok")]
                for path in ("/plain", "/local", "/loop", "/foreign", "/big", "/failed"):
                    before = len(server.requests)
                    try:
                        fetch(path)
                    except ValueError as exc:
                        assert "secret" not in str(exc) and "sample" not in str(exc)
                    else:
                        raise AssertionError(path)
                    # TLS rejects the untrusted hostname before an HTTP request.
                    assert len(server.requests) == before + 1, path
                for path, error in (("/auth","auth"), ("/denied","auth"), ("/foreign","tls"), ("/failed","http")):
                    with patch.object(feeds, "_curl", wraps=feeds._curl) as calls:
                        try:
                            feeds.fetch(source + path, "vlmain", "direct-first", compat=feeds.COMPAT)
                        except ValueError as exc:
                            assert str(exc) == feeds.watch.FAULTS[error], path
                        else:
                            raise AssertionError(path)
                        assert calls.call_count == (2 if path == "/foreign" else 1), path
        finally:
            server.shutdown()
            thread.join(timeout=3)
    print("Real HTTPS subscription verified redirects, host and certificate checks, limits and no token forwarding.")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        subprocess.run(["unshare", "--net", "--mount", "--propagation", "private",
                        sys.executable, "-B", __file__, "isolated"], check=True, timeout=90)
    else:
        scenario()
