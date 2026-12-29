"""Regression cases for the panel. Run from the repository root with
PYTHONPATH=. python3 -B path/to/test_panel_audit.py -v

No browser, server, router, external programs or network are needed. Exercise
the actual HTTP dispatcher and config files using in-memory HTTP requests.
"""
import io
import json
import re
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from email.message import Message
from http.client import HTTPResponse
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from vless import config, routecheck, routeconfig, web, web_network


class PanelAudit(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "config.json"
        template = "vless://11111111-2222-3333-4444-555555555555@192.0.2.{}:443?security=tls"
        config.save(self.path, dict(rail="wgclt2", wan="eth3",
                                    main=template.format(10), backup=template.format(20)))
        # Use the real listener and Host checks without opening a network socket.
        self.server = object.__new__(web._Panel)
        self.server.__dict__.update(
            bind="127.0.0.1", ipv4_tls=None, ipv4_port=4443, certificate={"mode": "local"},
            directory=self.root, host="127.0.0.1:4443", server_port=4443, tls=object(),
            network_policy=web_network.read(self.root),
            status=lambda: config.status(self.root, self.root),
            auth=SimpleNamespace(rate=lambda ip, post: True,
                                 get=lambda ip, token: {"user": "admin", "role": "admin", "csrf": "local-test"}),
            updating=threading.Lock(),
        )
        # The controller is never started. The save-time check for ipset is
        # the only dependency on the installed router programs in these cases.
        have_ipset = patch("shutil.which", return_value="/mock/ipset")
        have_ipset.start()
        self.addCleanup(have_ipset.stop)

    def call(self, section, data=None, etag=None, connection=None):
        request = object.__new__(web._Handler)
        request.server = self.server
        request.connection = connection or SimpleNamespace(context=self.server.tls,
                                                           getsockname=lambda: ("127.0.0.1", self.server.server_port))
        request.client_address = ("127.0.0.1", 50000)
        request.request_version = "HTTP/1.1"
        request.requestline = "local unit test"
        request.command = "GET" if data is None else "POST"
        request.path = "/api/" + section
        request.headers = Message()
        request.headers["Host"] = self.server.host
        request.headers["Origin"] = "https://" + self.server.host
        request.headers["X-CSRF"] = "local-test"
        if etag:
            request.headers["If-Match"] = etag
        body = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()
        request.headers["Content-Type"] = "application/json"
        request.headers["Content-Length"] = str(len(body))
        request.rfile = io.BytesIO(body)
        request.wfile = io.BytesIO()
        request.dispatch()
        request.wfile.seek(0)
        response = HTTPResponse(SimpleNamespace(makefile=lambda *args: request.wfile))
        response.begin()
        return response.status, json.loads(response.read()), response.getheader("ETag")

    def test_retired_tls_connections_cannot_use_the_new_origin(self):
        for context, port in ((self.server.tls, 8443), (object(), self.server.server_port)):
            conn = SimpleNamespace(context=context, getsockname=lambda: ("127.0.0.1", port))
            self.assertEqual(self.call("status", connection=conn)[0], 421)

    def test_alt_context_is_rejected_after_listener_change(self):
        alt = self.server.ipv4_tls = object()
        conn = SimpleNamespace(context=alt, getsockname=lambda: ("127.0.0.2", 4443))
        self.assertTrue(self.server.current_listener(conn))
        self.assertEqual(self.call("status", connection=conn)[0], 421)
        self.server.ipv4_tls = None
        self.assertFalse(self.server.current_listener(conn))
        self.assertEqual(self.call("status", connection=conn)[0], 421)

    def test_geoip_selector_matches_api(self):
        source = (Path(web.__file__).parent / "static" / "app.js").read_text(encoding="utf-8")
        selector = re.search(r'const\s+rtCodes\s*=\s*"([^"]+)"', source)
        self.assertIsNotNone(selector, "Locate the country selector in app.js")
        self.assertSetEqual(set(selector[1].split()), set(routeconfig.COUNTRIES))

    def assert_concurrent_edit(self, section, first_edit, concurrent_edit):
        status, original, etag = self.call("status")
        self.assertEqual(status, 200)
        # As in the browser, the open form keeps a copy of every input.
        draft = dict(original[section], **first_edit)
        writer = config.update_dns if section == "dns" else config.update_routing
        writer(dict(original[section], **concurrent_edit), directory=self.root)
        status, body, _ = self.call(section, draft, etag)
        # A stale form may be rejected, or the two independent edits merged.
        self.assertIn(status, (200, 409, 412, 428), body)
        saved = config.read(self.path)[section]
        for key, value in concurrent_edit.items():
            self.assertEqual(saved[key], value,
                             f"HTTP {status} overwrote concurrent {section}.{key}")
        if status == 200:
            for key, value in first_edit.items():
                self.assertEqual(saved[key], value)

    def test_routing_save_preserves_concurrent_mac_rule(self):
        self.assert_concurrent_edit("routing", {"direct_domains": "www.example.com"},
                                    {"devices": "aa:bb:cc:dd:ee:ff vpn"})

    def test_dns_save_preserves_concurrent_router_setting(self):
        self.assert_concurrent_edit("dns", {"block_dot": True}, {"router": True})


    def test_concurrent_domain_checks_cannot_overwrite_one_another(self):
        # The panel currently admits two scans. Hold controller polling until
        # two different requests reach the single request file.
        self.server.scanning = threading.BoundedSemaphore(2)
        stop = threading.Event()
        wrote = {d: threading.Event() for d in ("first.example", "second.example")}
        save, submit = config.save, routecheck.request_check

        def observe(path, data):
            save(path, data)
            if "args" in data:
                wrote[data["args"]["domain"]].set()

        def request(**kwargs):
            return submit(runtime=self.root, timeout=1.5, **kwargs)

        def lookup(domain, **kwargs):
            return {"domain": domain, "rows": []}

        with patch.object(routecheck, "request_check", side_effect=request), \
             patch.object(config, "save", side_effect=observe), \
             patch.object(routecheck, "check", side_effect=lookup), \
             ThreadPoolExecutor(max_workers=3) as pool:
            try:
                calls = {}
                for domain, event in wrote.items():
                    calls[domain] = pool.submit(self.call, "routing/check", {"domain": domain})
                    # A second request may also be rejected immediately as busy.
                    event.wait(.3)
                worker = pool.submit(routecheck.serve_requests, stop, self.root, self.root)
                results = {domain: job.result(timeout=3) for domain, job in calls.items()}
            finally:
                stop.set()
            worker.result(timeout=2)
        for domain, (status, data, _) in results.items():
            if domain == "second.example" and status in (409, 429):
                continue
            self.assertEqual(status, 200, data)
            self.assertEqual(data["domain"], domain)

    def test_valid_large_policy_round_trip(self):
        def domains(prefix):
            return "\n".join(f"{prefix}{i:03d}" + "a" * 15 + ".example.com" for i in range(256))

        def addresses(prefix):
            return "\n".join(f"{prefix}.{i}.123/32" for i in range(100, 228))

        policy = routeconfig.normalize(dict(
            mode="blocked",
            list_urls="\n".join("https://example.org/" + "a" * 998 + str(i) for i in range(8)),
            direct_domains=domains("a"), tunnel_domains=domains("b"),
            direct_subnets=addresses("130.222"), tunnel_subnets=addresses("131.222"),
            tunnel_clients=addresses("192.168"),
            extra_subnets="\n".join(f"192.168.{i}.0/24" for i in range(100, 132)),
            devices="\n".join(f"02:01:02:03:04:{i:02x} direct" for i in range(64)),
        ))
        config.update_routing(policy, directory=self.root)
        status, original, etag = self.call("status")
        self.assertEqual(status, 200)
        draft = dict(original["routing"], list_path="direct")
        self.assertIs(draft["geoip_cn"], True)
        self.assertIs(draft["geourl_cn"], False)
        for key, value in draft.items():
            if key not in ("geoip_cn", "geourl_cn"):
                self.assertIsInstance(value, str, key)
                self.assertLessEqual(len(value), 8192, key)
        status, body, _ = self.call("routing", draft, etag)
        self.assertEqual(status, 200, body)
        self.assertEqual(config.read(self.path)["routing"], draft)


if __name__ == "__main__":
    unittest.main()
