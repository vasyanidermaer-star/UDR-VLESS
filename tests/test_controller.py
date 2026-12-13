"""Local-only UniFi TLS fixture and inventory privacy boundaries."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import ssl
import stat
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

from vless import backup, clients, config, controller, upgrade

SITE = "abcd1234-1234-1234-1234-0123456789ab"
KEY = "synthetic-Unifi-key"
MAC = "aa:bb:cc:dd:ee:11"
ROW = {"mac": MAC, "ip": "192.168.11.3", "interface": "br0", "name": "DHCP-Laptop"}
UPSTREAM = dict(macAddress=MAC.upper(), ipAddress=ROW["ip"], name="Ноутбук")
ENABLE = {"operation": "enable", "site": "", "key": KEY}


def page(*rows, offset=0, total=None):
    return dict(data=list(rows), offset=offset, count=len(rows), totalCount=len(rows) if total is None else total)


class Clients(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.addCleanup(controller._cache.clear)

    def test_manual_overrides_lookup_and_is_searchable_offline(self):
        with patch.object(controller, "_fetch") as fetch:
            clients.rename(MAC.upper(), "  Дом  ", self.directory)
            data = clients.inventory([ROW], "laptop", self.directory)
            self.assertEqual((data[0]["name"], data[0]["local"], data[0]["source"]), ("Дом", ROW["name"], "manual"))
            self.assertEqual(clients.inventory([], "дОМ", self.directory)[0]["mac"], MAC)
            self.assertEqual(stat.S_IMODE((self.directory / clients.LABELS).stat().st_mode), 0o600)
            self.assertIn(clients.LABELS, backup.PORTABLE_STATE)
            for mac, value in [(MAC, "\n"), (MAC, "x" * 81), (MAC, None), ("bad", "x"), (MAC, "\u202e")]:
                with self.assertRaises(ValueError):
                    clients.rename(mac, value, self.directory)
            clients.rename(MAC, "", self.directory)
            self.assertEqual(clients.inventory([], "", self.directory), [])
            fetch.assert_not_called()

    @patch.object(controller, "_pin", return_value=None)
    def test_page_limits_and_site_selection(self, pin):
        for result in (page({"id": SITE}, total=2), page(), page({"id": "bad"}), page(total=2),
                       page({"id": SITE}, offset=1), {}, [], page({"id": SITE}, total=False)):
            with self.subTest(result=result), patch.object(controller, "_request", return_value=result):
                with self.assertRaises(controller.Unavailable):
                    controller.control(ENABLE, self.directory)
        self.assertFalse((self.directory / controller.FILE).exists())
        with patch.object(controller, "_request", return_value=page(UPSTREAM, total=4097)):
            with self.assertRaises(controller.Unavailable):
                controller.control(dict(ENABLE, site=SITE), self.directory)

    @patch.object(controller, "_pin", return_value=None)
    @patch.object(controller, "_request")
    def test_invalid_key_and_site_never_send_a_request(self, request, pin):
        for changes in ({"site": "../../other"}, {"key": KEY + "\r\nX: Other"}, {"key": []},
                        {"site": False}, {"host": "remote"}, {"operation": "refresh"}):
            with self.assertRaises(controller.Unavailable):
                controller.control(dict(ENABLE, **changes), self.directory)
        request.assert_not_called()

    @patch.object(controller, "_pin", return_value=None)
    def test_mismatch_and_conflicting_assignments_preserve_local_name(self, pin):
        for rows in ([dict(UPSTREAM, ipAddress="192.168.11.5")], [dict(UPSTREAM, name="\n")],
                     [dict(UPSTREAM, macAddress="unknown")], [dict(UPSTREAM, name=KEY)],
                     [dict(UPSTREAM, ipAddress="::1")], [UPSTREAM, dict(UPSTREAM, name="conflict")]):
            with patch.object(controller, "_request", return_value=page(*rows)):
                controller.control(dict(ENABLE, site=SITE), self.directory)
                self.assertEqual(clients.inventory([ROW], "", self.directory)[0]["name"], ROW["name"])

    @patch.object(controller, "_fetch", side_effect=controller.Unavailable("offline"))
    def test_downtime_preserves_previous_key_and_short_negative_cache(self, fetch):
        initial = dict(key=KEY, site=SITE)
        config.save(self.directory / controller.FILE, initial)
        with self.assertRaises(controller.Unavailable):
            controller.control(dict(ENABLE, key="another-key-value"), self.directory)
        self.assertEqual(controller.settings(self.directory), initial)
        for _ in range(2):
            data = clients.snapshot([ROW], directory=self.directory)
            self.assertEqual(data["devices"][0]["name"], ROW["name"])
            self.assertEqual(data["controller"]["error"], "offline")
        self.assertEqual(fetch.call_count, 2)
        with self.assertRaises(controller.Unavailable):
            controller.control({"operation": "refresh"}, self.directory)
        self.assertEqual(fetch.call_count, 3)

    def test_https_pagination_exact_pin_and_redaction(self):
        key, cert = self.directory / "fixture.key", self.directory / "fixture.crt"
        subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-x509", "-nodes", "-days", "1",
                        "-subj", "/CN=unifi.local", "-keyout", str(key), "-out", str(cert)],
                       check=True, capture_output=True)
        seen = []
        replies = [(200, page({"id": SITE})), (200, page(UPSTREAM, total=2)),
                   (200, page({"name": "anonymous"}, offset=1, total=2)), (302, {}), (403, {"key": KEY})]

        class Handler(BaseHTTPRequestHandler):
            def handle(self):
                try:
                    super().handle()
                except (BrokenPipeError, ConnectionResetError):
                    # An intentional pin mismatch closes TLS before the first GET.
                    pass

            def log_message(self, *_):
                pass

            def do_GET(self):
                seen.append((self.path, self.headers["X-API-Key"]))
                code, data = replies.pop(0)
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                if code == 302:
                    self.send_header("Location", "/redirect")
                self.end_headers()
                self.wfile.write(json.dumps(data).encode())

        server = HTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, args=(.05,), daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        with patch.object(controller, "PORT", server.server_port), patch.object(controller, "CERTIFICATE", cert):
            ctx, _ = controller._pin()
            with patch.object(controller, "_pin", return_value=(ctx, b"wrong")):
                with self.assertRaises(controller.Unavailable):
                    controller.control(ENABLE, self.directory)
            self.assertFalse(seen)
            result = controller.control(ENABLE, self.directory)
            self.assertEqual(result["count"], 1)
            self.assertIn(controller.FILE, upgrade.STATE)
            self.assertNotIn(controller.FILE, backup.PORTABLE_STATE)
            self.assertEqual(stat.S_IMODE((self.directory / controller.FILE).stat().st_mode), 0o600)
            self.assertNotIn(KEY, str(result))
            self.assertEqual(clients.inventory([ROW], "laptop", self.directory)[0]["name"], "Ноутбук")
            clients.rename(MAC, "Work", self.directory)
            self.assertEqual(clients.inventory([ROW], "ноутбук", self.directory)[0]["name"], "Work")
            self.assertEqual(len(seen), 3)
            self.assertEqual(seen[-1], (controller.ROOT + "/" + SITE + "/clients?offset=1&limit=100", KEY))
            for _ in range(2):
                with self.assertRaises(controller.Unavailable) as error:
                    controller.control({"operation": "refresh"}, self.directory)
                self.assertNotIn(KEY, str(error.exception))
            self.assertEqual(len(seen), 5)
            self.assertTrue(all(path.startswith(controller.ROOT) for path, _ in seen))
            controller.control({"operation": "off"}, self.directory)
            self.assertNotIn(KEY, (self.directory / controller.FILE).read_text())
            self.assertNotIn(self.directory, controller._cache)
            self.assertFalse(controller.view(self.directory)[1]["enabled"])
