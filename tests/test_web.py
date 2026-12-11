"""Локальный HTTPS с тестовым сертификатом. Внешняя сеть не используется."""

import http.client
import json
import shutil
import ssl
import stat
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from vless import web


class WebPolicy(unittest.TestCase):
    def test_only_private_ipv4(self):
        for addr in ("192.168.0.1", "10.0.1.2", "172.31.255.1", "127.0.0.1"):
            self.assertTrue(web._local(addr))
        for addr in ("0.0.0.0", "8.8.8.8", "100.64.0.1", "172.32.0.1", "169.254.5.6"):
            self.assertFalse(web._local(addr))
            with self.assertRaises(ValueError):
                web._Panel(addr, 0, None, None, None)

    def test_password(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "web.auth"
            for invalid in ("weak", "a" * 257, " " * 20):
                with self.assertRaises(ValueError):
                    web.set_password(root, invalid)
            web.set_password(root, "some-test-pass")
            self.assertNotIn(b"some-test-pass", path.read_bytes())
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_attempt_limit(self):
        with tempfile.TemporaryDirectory() as root:
            web.set_password(root, "some-test-pass")
            auth = web._Auth(root)
            for _ in range(5):
                self.assertEqual(auth.login("10.0.0.1", "admin", None)[0], 401)
            self.assertEqual(auth.login("10.0.0.1", "admin", "some-test-pass")[0], 429)
            self.assertEqual(auth.login("10.0.0.2", "admin", "some-test-pass")[0], 200)


@unittest.skipUnless(shutil.which("openssl"), "Для тестового сертификата нужен openssl")
class TestHTTPS(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.dir = Path(root.name)
        subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-x509", "-nodes", "-days", "1",
                        "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", "web.key", "-out", "web.crt"], cwd=root.name, check=True, capture_output=True)
        self.tls = ssl.create_default_context(cafile=str(self.dir / "web.crt"))
        web.set_password(self.dir, "some-test-pass")
        self.status = Mock(return_value={"active": "vlmain", "secret": "hidden", "running": True,
                                         "main": {"host": "vpn.test", "uuid": "hidden"}})
        self.configure = Mock()
        self.panel = web._Panel("127.0.0.1", 0, self.dir, self.status, self.configure)
        thread = threading.Thread(target=self.panel.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        self.addCleanup(self.panel.server_close)
        self.addCleanup(self.panel.shutdown)
        self.login_data = {"user": "admin", "password": "some-test-pass"}
        self.origin = "https://" + self.panel.host
        self.headers = {"Content-Type": "application/json", "Origin": self.origin}
        self.cookie = ""

    def call(self, path, data=None, **headers):
        conn = http.client.HTTPSConnection(self.panel.host, context=self.tls, timeout=5)
        try:
            hdr = dict(self.headers, **headers)
            if self.cookie:
                hdr["Cookie"] = self.cookie
            conn.request("POST" if data is not None else "GET", path,
                         json.dumps(data) if data is not None else None, headers=hdr)
            response = conn.getresponse()
            self.received = response.headers
            return response.status, response.read()
        finally:
            conn.close()

    def login(self):
        self.assertEqual(self.call("/api/login", self.login_data)[0], 200)
        cookie = self.received.get("Set-Cookie")
        for x in ("HttpOnly", "SameSite=Strict", "Secure"):
            self.assertIn(x, cookie)
        self.cookie = cookie.split(";")[0]
        code, body = self.call("/api/status")
        self.assertEqual(code, 200)
        self.assertNotIn(b"hidden", body)
        self.assertIn(b"vpn.test", body)
        return json.loads(body)["csrf"]

    def test_security_and_update(self):
        for path in web._ASSETS:
            self.assertEqual(self.call(path)[0], 200)
            self.assertEqual(self.received["Cache-Control"], "no-store")
            self.assertIn("frame-ancestors 'none'", self.received["Content-Security-Policy"])
        self.assertEqual(self.call("/", Host="foreign.test")[0], 421)
        self.assertEqual(self.call("/api/status")[0], 401)
        self.assertEqual(self.call("/api/login", self.login_data, Origin="https://foreign.test")[0], 403)
        self.assertEqual(self.call("/api/login", {"user": "admin", "password": "bad"})[0], 401)
        csrf = self.login()
        update = {"backup": " vless://example "}
        self.assertEqual(self.call("/api/configure", update)[0], 403)
        self.headers["X-CSRF"] = csrf
        self.assertEqual(self.call("/api/configure", update, Origin="null")[0], 403)
        self.assertEqual(self.call("/api/configure", {})[0], 400)
        self.assertEqual(self.call("/api/configure", {"backup": ["bad"]})[0], 400)
        self.configure.assert_not_called()
        self.assertEqual(self.call("/api/configure", update)[0], 200)
        self.configure.assert_called_once_with("", "vless://example")
        self.configure.side_effect = ValueError("Ошибка проверки")
        self.assertEqual(self.call("/api/configure", update)[0], 400)
        self.configure.side_effect = OSError("secret")
        code, body = self.call("/api/configure", update)
        self.assertEqual(code, 500)
        self.assertNotIn(b"secret", body)
        self.assertEqual(self.call("/api/logout", {})[0], 200)
        self.assertEqual(self.call("/api/status")[0], 401)

    def test_tuning_api_validation_and_lock(self):
        data = {"mtu_main": 1380, "mtu_backup": 1460, "recover": 90}
        self.assertEqual(self.call("/api/tuning", data)[0], 401)
        self.assertEqual(self.call("/api/tools/job")[0], 401)
        csrf = self.login()
        self.assertEqual(self.call("/api/tuning", data)[0], 403)
        self.headers["X-CSRF"] = csrf
        for bad in ({}, {"mtu_main": True}, {"mtu_backup": 1501}, {"mtu_main": "1400"},
                    {"recover": -1}, {"recover": 86401}, {"main": "vless://secret"}):
            self.assertEqual(self.call("/api/tuning", bad)[0], 400)
        self.assertEqual(self.call("/api/tuning", data, Origin="null")[0], 403)
        with self.panel.updating:
            self.assertEqual(self.call("/api/tuning", data)[0], 409)
        with patch("vless.web.config.tune", return_value="OK") as tune:
            self.assertEqual(self.call("/api/tuning", data)[0], 202)
            # Wait for the worker using the same operation lock, not a sleep.
            self.assertTrue(self.panel.updating.acquire(timeout=4))
            self.panel.updating.release()
            tune.assert_called_once_with(directory=self.dir, **data)
            job = json.loads(self.call("/api/tools/job")[1])
            self.assertTrue(job["ok"])
            self.assertIn("OK", job["lines"])

    def test_tools_api(self):
        self.headers["X-CSRF"] = self.login()
        for bad in ({"tool": "shell", "role": "main"}, {"tool": "bench", "role": "eth3"},
                    {"tool": "bench", "role": "main", "mib": 1000},
                    {"tool": "diagnostics", "role": "main", "url": "https://example.net"}):
            self.assertEqual(self.call("/api/tools/run", bad)[0], 400)
        with patch("vless.web.bench.run") as run:
            self.assertEqual(self.call("/api/tools/run", {"tool": "bench", "role": "backup", "streams": 8, "mib": 32})[0], 202)
            self.assertTrue(self.panel.updating.acquire(timeout=4))
            self.panel.updating.release()
            self.assertEqual(run.call_args.args, ("backup", 8, 32))
            self.assertTrue(json.loads(self.call("/api/tools/job")[1])["ok"])

    def test_tuning_status_allowlist(self):
        public = web._public({"main": {"mtu": 1380, "mtu_actual": 1380, "uuid": "secret"}})
        self.assertEqual(public["main"]["mtu"], 1380)
        self.assertEqual(public["main"]["mtu_actual"], 1380)
        self.assertNotIn("secret", json.dumps(public))

    def test_vps_access_control_and_scan(self):
        host = {"host": "192.0.2.20", "ssh_port": 2222}
        job = {"main": host}
        with patch("vless.web.vps.scan", return_value={"ip": host["host"]}) as scan:
            self.assertEqual(self.call("/api/vps/job")[0], 401)
            self.assertEqual(self.call("/api/vps/scan", host)[0], 401)
            self.assertEqual(self.call("/api/vps/setup", job)[0], 401)
            csrf = self.login()
            self.assertEqual(self.call("/api/vps/scan", host)[0], 403)
            self.assertEqual(self.call("/api/vps/setup", job)[0], 403)
            self.headers["X-CSRF"] = csrf
            self.assertEqual(self.call("/api/vps/scan", host, Origin="null")[0], 403)
            scan.assert_not_called()
            self.assertEqual(self.call("/api/vps/scan", host)[0], 200)
            scan.assert_called_once_with(host["host"], 2222, self.dir)
            self.assertEqual(self.call("/api/vps/setup", {"main": ""})[0], 400)

    def test_vps_lock_and_redacted_job(self):
        self.headers["X-CSRF"] = self.login()
        entered, finish = threading.Event(), threading.Event()

        def delayed(data, directory, progress):
            progress("Подключение")
            entered.set()
            finish.wait(5)
            raise RuntimeError(data["main"]["password"])

        job = {"main": {"password": "secret-test-only"}}
        with patch("vless.web.vps.provision", side_effect=delayed):
            self.assertEqual(self.call("/api/vps/setup", job)[0], 202)
            try:
                self.assertTrue(entered.wait(3))
                self.assertEqual(self.call("/api/vps/setup", job)[0], 409)
                self.assertEqual(self.call("/api/configure", {"main": "vless://example"})[0], 409)
                code, body = self.call("/api/vps/job")
                self.assertEqual(code, 200)
                self.assertTrue(json.loads(body)["running"])
                self.assertNotIn(b"secret-test-only", body)
            finally:
                finish.set()
            self.assertTrue(self.panel.updating.acquire(timeout=3))
            self.panel.updating.release()
            _, body = self.call("/api/vps/job")
            self.assertNotIn(b"secret-test-only", body)
            self.assertFalse(json.loads(body)["ok"])
            self.assertFalse(json.loads(body)["running"])
            self.configure.assert_not_called()

    def test_password_revokes_session(self):
        self.login()
        web.set_password(self.dir, "second-test-pass")
        self.assertEqual(self.call("/api/status")[0], 401)
