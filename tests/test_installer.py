"""Installer regression tests; never modify /data or systemd."""
import errno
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
from argparse import Namespace
from functools import partial
from unittest.mock import patch

import ctl
from test_config import CFG
from vless import config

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


class FirstInstall(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.path = self.base / "config.json"
        self.args = Namespace(cmd="setup", rail=CFG["rail"], web="192.168.10.1", port=4443, vps=True)
        self.update = partial(config.update, directory=self.base)

        def mock_attr(obj, name, **kwargs):
            change = patch.object(obj, name, **kwargs)
            self.addCleanup(change.stop)
            return change.start()

        mock_attr(ctl, "BASE", new=self.base)
        mock_attr(config, "update", new=self.update)
        mock_attr(ctl, "choose_rail", return_value=CFG.copy())
        check_output = subprocess.check_output
        mock_attr(ctl.subprocess, "check_output", side_effect=lambda command, **kw:
                  "" if command[0] == "ip" else check_output(command, **kw))
        mock_attr(ctl, "service", side_effect=AssertionError("unexpected service operation"))
        self.vps = mock_attr(ctl, "setup_vps")
        self.bind = mock_attr(ctl.socket, "socket").return_value.__enter__.return_value.bind

    def test_busy_port_precedes_config_and_vps(self):
        self.bind.side_effect = OSError(errno.EADDRINUSE, "Address already in use")
        with self.assertRaises(OSError):
            ctl.setup(self.args)
        self.vps.assert_not_called()
        self.assertFalse(self.path.exists())
        self.assertFalse((self.base / "web.json").exists())

    def test_password_mismatch_without_tty_does_not_block_retry(self):
        with patch.object(ctl.sys.stdin, "isatty", return_value=False), \
                patch.object(ctl, "secret", side_effect=["first", "second"]):
            with self.assertRaisesRegex(ValueError, "не совпадают"):
                ctl.setup(self.args)
        self.vps.assert_not_called()
        self.assertFalse(self.path.exists())
        self.assertFalse((self.base / "web.auth").exists())

    def test_web_failure_keeps_existing_files(self):
        for name in ("web.auth", "web.key", "web.crt"):
            (self.base / name).write_bytes(b"existing" * 6)
        with patch.object(ctl.subprocess, "run", side_effect=subprocess.CalledProcessError(1, "openssl")):
            with self.assertRaises(subprocess.CalledProcessError):
                ctl.setup(self.args)
        self.vps.assert_not_called()
        self.assertFalse(self.path.exists())
        for name in ("web.auth", "web.key", "web.crt"):
            self.assertEqual((self.base / name).read_bytes(), b"existing" * 6)

    @unittest.skipUnless(shutil.which("openssl"), "TLS test needs openssl")
    def test_retry_on_free_port_creates_usable_panel(self):
        self.args.vps = False
        self.bind.side_effect = [OSError(errno.EADDRINUSE, "Address already in use"), None]
        with self.assertRaises(OSError):
            ctl.setup(self.args)
        self.args.port += 1
        with patch.object(ctl, "secret", return_value="example-password"):
            ctl.setup(self.args)
        self.assertEqual(config.read(self.path)["rail"], CFG["rail"])
        self.assertEqual(config.read(self.base / "web.json"),
                         dict(bind=self.args.web, port=self.args.port))
        self.assertTrue(ctl.web.verify_password(self.base, "example-password"))
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(
            str(self.base / "web.crt"), str(self.base / "web.key"))

    def test_interrupted_vps_removes_only_new_unchanged_draft(self):
        self.args.web = None
        self.vps.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            ctl.setup(self.args)
        self.assertFalse(self.path.exists())
        self.update(route=CFG.copy())
        original = self.path.read_bytes()
        with self.assertRaises(KeyboardInterrupt):
            ctl.setup(self.args)
        self.assertEqual(self.path.read_bytes(), original)

    def panel_files(self):
        return {p.name: p.read_bytes() for p in self.base.glob("web.*")}

    @unittest.skipUnless(shutil.which("openssl"), "TLS test needs openssl")
    def test_interrupted_web_vps_discards_password_and_tls(self):
        def cancel():
            self.assertEqual(self.panel_files(), {})
            stage, = self.base.glob(".web-*")
            self.assertEqual(stage.stat().st_mode & 0o777, 0o700)
            self.assertEqual({p.name for p in stage.iterdir()},
                             {"web.auth", "web.key", "web.crt", "web.json"})
            raise KeyboardInterrupt

        self.vps.side_effect = cancel
        with patch.object(ctl, "secret", return_value="example-password"):
            with self.assertRaises(KeyboardInterrupt):
                ctl.setup(self.args)
        self.assertFalse(self.path.exists())
        self.assertEqual(self.panel_files(), {})
        self.assertFalse(list(self.base.glob(".web-*")))

    @unittest.skipUnless(shutil.which("openssl"), "TLS test needs openssl")
    def test_existing_login_is_untouched_by_cancelled_preflight(self):
        from vless import web_sessions
        self.args.vps = False
        with patch.object(ctl, "secret", return_value="example-password"):
            ctl.setup(self.args)
        session = web_sessions.path(self.base)
        session.parent.mkdir(mode=0o700, exist_ok=True)
        session.write_bytes(b"existing-session")
        self.args.web = "192.168.10.2"
        self.args.vps = True
        self.vps.side_effect = ValueError("cancelled")
        with self.assertRaisesRegex(ValueError, "cancelled"):
            ctl.setup(self.args)
        self.assertEqual(session.read_bytes(), b"existing-session")

    @unittest.skipUnless(shutil.which("openssl"), "TLS test needs openssl")
    def test_new_address_keeps_old_panel_on_setup_and_publish_failures(self):
        self.args.vps = False
        with patch.object(ctl, "secret", return_value="example-password"):
            ctl.setup(self.args)
        original = self.panel_files()
        self.args.web = "192.168.10.2"
        self.args.vps = True
        self.vps.side_effect = ValueError("cancelled")
        with self.assertRaisesRegex(ValueError, "cancelled"):
            ctl.setup(self.args)
        self.assertEqual(self.panel_files(), original)
        self.assertFalse(list(self.base.glob(".web-*")))

        # A late write failure must roll back both published TLS files.
        replace = os.replace
        def fail_settings(src, dst):
            if dst == self.base / "web.json" and Path(src).name == "web.json":
                raise OSError("failed to publish web.json")
            return replace(src, dst)

        with patch.object(ctl.os, "replace", side_effect=fail_settings):
            with self.assertRaisesRegex(OSError, "failed to publish web.json"):
                ctl.web_setup(self.args.web, self.args.port)
        self.assertEqual(self.panel_files(), original)
        self.assertFalse(list(self.base.glob(".web-*")))

    @unittest.skipUnless(shutil.which("openssl"), "TLS test needs openssl")
    def test_password_created_during_provisioning_is_preserved(self):
        self.vps.side_effect = lambda: (self.base / "web.auth").write_bytes(b"x" * 48)
        with patch.object(ctl, "secret", return_value="example-password"):
            with self.assertRaisesRegex(ValueError, "web.auth"):
                ctl.setup(self.args)
        self.assertEqual(self.panel_files(), {"web.auth": b"x" * 48})
        self.assertFalse(self.path.exists())
        self.assertFalse(list(self.base.glob(".web-*")))

    def test_vps_failure_does_not_delete_changed_config(self):
        self.args.web = None

        def concurrent_edit():
            self.update(recover=321)
            raise ValueError("cancelled")

        self.vps.side_effect = concurrent_edit
        with self.assertRaisesRegex(ValueError, "cancelled"):
            ctl.setup(self.args)
        self.assertEqual(config.read(self.path)["recover"], 321)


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

    def test_wrapper_locks_and_working_directory(self):
        with tempfile.TemporaryDirectory() as work:
            base = Path(work)
            script = SCRIPT.read_text().split('<<\'CMD\'\n', 1)[1].split('\nCMD\n', 1)[0]
            script = script.replace("BASE=/data/udr-vless", "BASE=" + str(base))
            script = script.replace('exec /usr/bin/python3 -X utf8 -IB "$BASE/app/ctl.py" "$@"',
                                    'pwd; flock -n "$BASE/install.lock" true')
            for args in (("xray", "check"), ("backup", "restore"), ("backup", "remote", "restore")):
                result = subprocess.run(["bash", "-c", script, "wrapper", *args], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), str(Path.cwd()))
            for command in (("update", "apply"), ("drift", "repair")):
                result = subprocess.run(["bash", "-c", script, "wrapper", *command], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stdout.strip(), str(base))
            (base / "app").mkdir()
            (base / "app/install.sh").write_text('printf "%s\\n" "$@"\n')
            for command in (("uninstall", "--dry-run"), ("purge", "--confirm", "a" * 20), ("restore",)):
                result = subprocess.run(["bash", "-c", script, "wrapper", *command], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stdout.splitlines(), ["--" + command[0], *command[1:]])
            other = subprocess.run(["bash", "-c", script, "wrapper", "status"], capture_output=True, text=True)
            self.assertNotEqual(other.returncode, 0)
            self.assertEqual(other.stdout.strip(), str(base))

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
