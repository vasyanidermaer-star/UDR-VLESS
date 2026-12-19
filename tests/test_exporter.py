import http.client
import os
from pathlib import Path
import socket
import stat
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from vless import app_restore, backup, config, exporter, metrics, upgrade


class Prometheus(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.run_dir = self.base / "run"
        self.run_dir.mkdir()
        self.bind = "127.0.0.1"
        with socket.socket() as sock:
            sock.bind((self.bind, 0))
            self.port = sock.getsockname()[1]
        self.policy = dict(bind=self.bind, port=self.port, allow=[self.bind], compat=True)
        self.file = self.run_dir / exporter.TEXT

    def start(self):
        stop = threading.Event()
        worker = threading.Thread(target=exporter.run, args=(stop, self.base, self.run_dir), daemon=True)
        worker.start()
        self.addCleanup(worker.join, 4)
        self.addCleanup(stop.set)
        self.wait(lambda: exporter.status(self.base, self.run_dir)["fresh"])
        return stop, worker

    def wait(self, fn):
        end = time.monotonic() + 10
        while not fn() and time.monotonic() < end:
            time.sleep(.05)
        self.assertTrue(fn())

    def request(self, method="GET", path="/metrics", **headers):
        conn = http.client.HTTPConnection(self.bind, self.port, timeout=4)
        try:
            conn.request(method, path, headers=headers)
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def test_panel_requires_explicit_consent_and_the_reviewed_revision(self):
        saved = exporter.panel(self.base, self.run_dir)
        fields = dict(settings=self.policy, password="synthetic", expected=saved["expected"], confirm="HTTP")
        for bad in (dict(fields, confirm=True), dict(fields, confirm=""), dict(fields, expected=None),
                    dict(fields, ip="127.0.0.1"), dict(fields, settings=dict(self.policy, allow=["0.0.0.0/0"])),
                    dict(fields, settings=exporter.DEFAULT)):
            with self.assertRaises(ValueError):
                exporter.review(bad)
        normalized = exporter.review(fields)
        exporter.configure(normalized, self.base, confirm="HTTP", expected=fields["expected"])
        view = exporter.panel(self.base, self.run_dir)
        self.assertNotEqual(view["expected"], saved["expected"])
        self.assertFalse(view["listening"])
        with self.assertRaisesRegex(ValueError, "изменились"):
            exporter.configure(exporter.DEFAULT, self.base, expected=saved["expected"])
        self.assertEqual(view["settings"], exporter.settings(self.base))
        self.assertNotIn("synthetic", str(view))

    def test_only_explicit_http_on_specific_lan_ip_non_portable(self):
        self.assertIn(exporter.FILE, upgrade.STATE)
        self.assertNotIn(exporter.FILE, backup.PORTABLE_STATE)
        for changes in (dict(bind="0.0.0.0"), dict(bind="203.0.113.1"), dict(bind="::1"),
                        dict(allow=[]), dict(allow=["0.0.0.0/0"]), dict(allow=["100.64.0.1"]),
                        dict(allow=["8.8.8.8"]), dict(port=True), dict(port=80), dict(port=65536),
                        dict(compat=1), dict(extra=1)):
            with self.assertRaises(ValueError):
                exporter.configure(dict(self.policy, **changes), self.base, confirm="HTTP")
        with self.assertRaises(ValueError):
            exporter.configure(self.policy, self.base)
        self.assertFalse((self.base / exporter.FILE).exists())
        self.assertEqual(exporter.settings(self.base), dict(compat=False))
        self.assertEqual(exporter.PERIOD, 15)
        valid = dict(self.policy, bind="192.168.10.1", allow=["192.168.10.2", "10.1.0.0/20"])
        self.assertEqual(exporter.normalize(valid)["allow"], ["192.168.10.2/32", "10.1.0.0/20"])

    def test_textfile_without_socket_and_scope_reconfiguration(self):
        config.save(self.base / "config.json", dict(main="private-link", backup="not-public"))
        stop, worker = self.start()
        self.assertEqual(self.file.read_text(), metrics.prometheus(metrics.snapshot(self.base, self.run_dir)))
        self.assertEqual(stat.S_IMODE(self.file.stat().st_mode), 0o600)
        self.assertNotIn("awg_", self.file.read_text())
        self.assertFalse(exporter.status(self.base, self.run_dir)["listening"])
        exporter.configure(self.policy, self.base, confirm="HTTP")
        self.wait(lambda: exporter.status(self.base, self.run_dir)["listening"])
        with self.assertRaises(ValueError):
            app_restore.compatible(self.base, "1.6.0-rc.72")
        code, data = self.request()
        self.assertEqual(code, 200)
        self.assertEqual(self.file.read_bytes(), data)
        self.assertNotIn(b"private-link", data)
        self.assertNotIn(b"not-public", data)
        self.assertIn(b'awg_active{tunnel="backup"} 0', data)
        self.assertIn(b'udr_vless_channel_up{profile="primary",role="main"} 0', data)
        self.assertNotIn(b"handshake", data)
        for kwargs in ({"method":"POST"}, {"path":"/"}, {"path":"/api/metrics"}, {"path":"/metrics?a=1"},
                       {"path":"/../config.json"}, {"Host":"invalid.test"}, {"Cookie":"abc"},
                       {"Authorization":"Bearer nope"}, {"Origin":"https://external.test"}):
            self.assertEqual(self.request(**kwargs), (404, b""))
        exporter.configure(dict(self.policy, allow=["127.0.0.2"]), self.base, confirm="HTTP")
        self.wait(lambda: exporter.status(self.base, self.run_dir)["listening"])
        with self.assertRaises((OSError, http.client.RemoteDisconnected)):
            self.request()
        exporter.configure(exporter.DEFAULT, self.base)
        self.wait(lambda: exporter.status(self.base, self.run_dir)["fresh"])
        self.assertFalse(exporter.status(self.base, self.run_dir)["listening"])
        with self.assertRaises(OSError):
            self.request()
        self.assertNotIn("awg_", self.file.read_text())
        stop.set()
        worker.join(timeout=4)
        self.assertFalse(worker.is_alive())
        self.assertFalse(self.file.exists())

    def test_disable_between_open_and_validation_returns_a_consistent_snapshot(self):
        path = self.base / exporter.FILE
        exporter.configure(self.policy, self.base, confirm="HTTP")
        previous = exporter.settings(self.base)
        fstat = os.fstat

        def disable(fd):
            # The panel unlinks the optional settings file to close the port.
            path.unlink()
            return fstat(fd)

        with patch.object(os, "fstat", side_effect=disable) as opened:
            self.assertEqual(exporter.settings(self.base), previous)
            opened.assert_called_once()
        self.assertEqual(exporter.settings(self.base), exporter.DEFAULT)

    def test_invalid_exporter_file_never_falls_back_to_an_open_listener(self):
        path = self.base / exporter.FILE
        for content in (b"[]", b"null", b"{", b"\xff", b'{"compat":true}' + b" " * 4096):
            path.write_bytes(content)
            with self.assertRaises(ValueError):
                exporter.settings(self.base)
        path.unlink()
        os.mkfifo(path)
        with self.assertRaises(ValueError):
            exporter.settings(self.base)
        path.unlink()
        origin = self.base / "other.json"
        config.save(origin, exporter.normalize(self.policy))
        path.symlink_to(origin)
        with self.assertRaises(ValueError):
            exporter.settings(self.base)
        origin.unlink()
        with self.assertRaises(ValueError):
            exporter.settings(self.base)

    def test_address_unavailable_does_not_stop_file(self):
        exporter.configure(self.policy, self.base, confirm="HTTP")
        with socket.socket() as existing:
            existing.bind((self.bind, self.port))
            existing.listen()
            self.start()
            self.assertFalse(exporter.status(self.base, self.run_dir)["listening"])
            self.assertIn("udr_vless_channel_up", self.file.read_text())
