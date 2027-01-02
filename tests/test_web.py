"""Локальный HTTPS с тестовым сертификатом. Внешняя сеть не используется."""

import http.client
import json
import os
import shutil
import ssl
import stat
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from vless import config, profiles, web


class WebPolicy(unittest.TestCase):
    def test_only_private_ipv4(self):
        for addr in ("192.168.0.1", "10.0.1.2", "172.31.255.1", "127.0.0.1"):
            self.assertTrue(web._local(addr))
        for addr in ("0.0.0.0", "8.8.8.8", "100.64.0.1", "172.32.0.1", "169.254.5.6"):
            self.assertFalse(web._local(addr))
            with self.assertRaises(ValueError):
                web._Panel(addr, 0, None, None, None)

    def test_network_allowlist_is_explicit_and_private(self):
        from vless import web_network as net
        self.assertFalse(net.allows(net.DEFAULT, "100.64.0.1"))
        settings=net.normalize(dict(allow=["100.64.0.0/10","10.0.0.1"],hosts=["UDR.home","192.168.1.1"]))
        self.assertTrue(net.allows(settings,"100.65.0.2"))
        self.assertTrue(net.allows(settings,"10.0.0.1"))
        self.assertFalse(net.allows(settings,"10.0.0.2"))
        self.assertEqual(net.authorities(settings,"router.home",443),{"router.home","udr.home","192.168.1.1"})
        for bad in ([],["0.0.0.0/0"],["192.168.0.0/15"],["172.15.0.0/16"],["2001:db8::1"],[42],["8.8.8.8"]):
            with self.assertRaises(ValueError):
                net.normalize(dict(allow=bad,hosts=[]))
        for name in ("*.home","http://router.home","x.lan:4443","example.org/","8.8.8.8","127.1","x.lan\n"):
            with self.assertRaises(ValueError):
                net.normalize(dict(allow=["10.0.0.0/8"],hosts=[name]))

    def test_password(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "web.auth"
            for invalid in ("weak", "a" * 257, " " * 20):
                with self.assertRaises(ValueError):
                    web.set_password(root, invalid)
            web.set_password(root, "some-test-pass")
            self.assertNotIn(b"some-test-pass", path.read_bytes())
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_legacy_route_warning_does_not_change_config_or_other_messages(self):
        from vless import localization as loc
        notice = "Нет готовых списков: пока всё выбранное PBR через VLESS."
        saved = {"warning": notice + " Дополнение."}
        status = web._public({"routing_status": saved, "routing": {"label": notice}})
        self.assertEqual(status["routing"]["label"], notice)
        self.assertEqual(saved["warning"], notice + " Дополнение.")
        self.assertIn("через туннель. Дополнение.", status["routing_status"]["warning"])
        self.assertNotIn("VLESS", loc.message(status["routing_status"]["warning"]))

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
        # Run the same allowlisted network worker in-process with mocked I/O.
        self.panel.network = lambda action, fields, progress=lambda m: None: web.tool_control.execute(
            action, fields, progress, self.dir)
        thread = threading.Thread(target=self.panel.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        self.addCleanup(self.panel.server_close)
        self.addCleanup(self.panel.shutdown)
        self.login_data = {"user": "admin", "password": "some-test-pass"}
        self.origin = "https://" + self.panel.host
        self.headers = {"Content-Type": "application/json", "Origin": self.origin}
        self.cookie = ""

    def call(self, path, data=None, **headers):
        # Emulated CPUs can take several seconds for each PBKDF2 operation.
        conn = http.client.HTTPSConnection(self.panel.host, context=self.tls,
                                           timeout=float(os.environ.get("TEST_HTTPS_TIMEOUT", "5")))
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

    def test_panel_language_does_not_change_permissions_session_or_machine_api(self):
        en = {"X-UDR-Language": "en"}
        for path, lang, src in (("/", "ru", "/app.js"), ("/en", "en", "/app-en.js")):
            code, data = self.call(path)
            self.assertEqual(code, 200)
            self.assertIn(('<html lang="%s">' % lang).encode(), data)
            self.assertIn(('src="%s"' % src).encode(), data)
            self.assertEqual(self.received["Cache-Control"], "no-store")
            self.assertIn("frame-ancestors 'none'", self.received["Content-Security-Policy"])
            self.assertEqual(self.call(src)[0], 200)
            self.assertIn("text/javascript", self.received["Content-Type"])
        code, denial = self.call("/api/status", **en)
        self.assertEqual(code, 401)
        self.assertEqual(json.loads(denial)["error"], "Sign in to the dashboard.")
        self.assertEqual(self.call("/api/v1/status", **en), self.call("/api/v1/status"))
        code, failed = self.call("/api/login", dict(self.login_data, password="wrong"), **en)
        self.assertEqual(code, 401)
        self.assertIn("username, password and TOTP", json.loads(failed)["error"])
        token = self.login()
        tag = self.received["ETag"]
        self.assertEqual(json.loads(self.call("/api/status", **en)[1])["csrf"], token)
        self.assertEqual(self.received["ETag"], tag)
        code, refusal = self.call("/api/tuning", {"recover": 20}, **en)
        self.assertEqual(code, 403)
        self.assertIn("Reload the page", json.loads(refusal)["error"])
        self.assertIn("Обновите страницу", json.loads(self.call("/api/tuning", {"recover": 20})[1])["error"])
        self.assertFalse(self.configure.called)

    def test_session_restart_settings_revocation_and_cookie_lifetime(self):
        self.headers["X-CSRF"] = self.login()
        port = self.panel.server_port
        self.panel.shutdown()
        self.panel.server_close()
        self.panel = web._Panel("127.0.0.1", port, self.dir, self.status, self.configure)
        self.addCleanup(self.panel.server_close)
        threading.Thread(target=self.panel.serve_forever, args=(.05,), daemon=True).start()
        self.addCleanup(self.panel.shutdown)
        self.assertEqual(self.call("/api/session/touch", {})[0], 200)
        code, result = self.call("/api/access")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(result)["policy"], {"idle_minutes": 15, "lifetime_minutes": 30})
        path = "/api/session/policy"
        limits = dict(idle_minutes=2, lifetime_minutes=5, password=self.login_data["password"])
        self.assertEqual(self.call(path, limits, **{"X-CSRF": ""})[0], 403)
        self.assertEqual(self.call(path, dict(limits, password="wrong"))[0], 400)
        self.assertEqual(self.call(path, dict(limits, revision="x"))[0], 400)
        extended = dict(limits, lifetime_minutes=43200, requests_per_minute=600, posts_per_minute=150)
        self.assertEqual(self.call(path, extended)[0], 400)
        self.assertEqual(self.call(path, dict(extended, extended=True))[0], 200)
        self.assertEqual(self.call("/api/login", self.login_data)[0], 200)
        self.assertIn("Max-Age=2592000", self.received.get("Set-Cookie"))
        self.cookie = self.received.get("Set-Cookie").split(";")[0]
        self.headers["X-CSRF"] = json.loads(self.call("/api/status")[1])["csrf"]
        self.assertEqual(json.loads(self.call("/api/access")[1])["limits"]["posts_per_minute"], 150)
        self.assertEqual(self.call(path, limits), (200, b'{"reauth": true}'))
        self.assertIn("Max-Age=0", self.received.get("Set-Cookie"))
        self.assertEqual(self.call("/api/status")[0], 401)
        self.assertEqual(self.call("/api/login", self.login_data)[0], 200)
        self.assertIn("Max-Age=300", self.received.get("Set-Cookie"))
        self.cookie = self.received.get("Set-Cookie").split(";")[0]
        self.headers["X-CSRF"] = json.loads(self.call("/api/status")[1])["csrf"]
        self.assertEqual(self.call("/api/session/revoke-all", {"password": limits["password"]})[0], 200)
        self.assertEqual(self.call("/api/status")[0], 401)

    def test_router_reboot_requires_distinct_confirmed_admin_and_no_other_job(self):
        from vless import access
        path = "/api/router/reboot"
        data = {"password": self.login_data["password"], "confirm": True}
        with patch.object(web.profile_control, "request", return_value={"delay": 5}) as submit:
            self.assertEqual(self.call(path, data)[0], 401)
            self.headers["X-CSRF"] = self.login()
            self.assertEqual(self.call(path, data, **{"X-CSRF": ""})[0], 403)
            self.assertEqual(self.call(path, dict(data, password="wrong"))[0], 403)
            self.assertEqual(self.call(path, dict(data, confirm=1))[0], 400)
            self.assertEqual(self.call(path, dict(data, delay=1))[0], 400)
            self.assertEqual(self.call("/api/profiles/router-reboot", {})[0], 400)
            with self.panel.updating:
                self.assertEqual(self.call(path, data)[0], 409)
            submit.assert_not_called()
            self.assertEqual(self.call(path, data), (202, b'{"delay": 5}'))
            submit.assert_called_once_with("router-reboot", {}, timeout=8)
            submit.side_effect = ValueError("busy")
            self.assertEqual(self.call(path, data)[0], 409)
            self.assertNotIn(data["password"].encode(), self.call("/api/events")[1])
            access.set_user("op", "operator", data["password"], self.dir)
            self.assertEqual(self.call("/api/login", dict(self.login_data, user="op"))[0], 200)
            self.cookie = self.received.get("Set-Cookie").split(";")[0]
            self.headers["X-CSRF"] = json.loads(self.call("/api/status")[1])["csrf"]
            self.assertEqual(self.call(path, data)[0], 403)
            self.assertEqual(submit.call_count, 2)

    def test_local_unifi_credentials_and_inventory(self):
        from vless import controller
        path = "/api/routing/controller"
        self.assertEqual(self.call(path)[0], 401)
        token = self.login()
        secret = "unifi-hidden-key"
        data = {"operation": "enable", "site": "", "key": secret, "password": self.login_data["password"]}
        self.assertEqual(self.call(path, data)[0], 403)
        self.headers["X-CSRF"] = token
        self.assertEqual(self.call(path, dict(data, password="invalid"))[0], 403)
        mac = "aa:bb:cc:dd:ee:11"
        site = "46c42ec4-0e91-437c-ab42-306a6bbc6827"
        with patch.object(controller, "_fetch", return_value=(site, {mac: (None, "Network-name")})):
            status, body = self.call(path, data)
            self.assertEqual(status, 200)
            self.assertNotIn(secret.encode(), body)
            self.assertNotIn(secret.encode(), self.call(path)[1])
            with patch.object(web.routecheck, "devices", return_value=[dict(mac=mac, ip="10.0.0.5")]):
                status, body = self.call("/api/routing/devices")
                self.assertEqual(status, 200)
                self.assertIn(b"Network-name", body)
                self.assertNotIn(secret.encode(), body)
                self.assertEqual(self.call("/api/routing/label", {"mac": mac, "name": "manual-name"})[0], 200)
                self.assertEqual(json.loads(self.call("/api/routing/devices")[1])["devices"][0]["name"], "manual-name")
            self.assertEqual(self.call(path, {"operation": "off"})[0], 403)
            self.assertEqual(self.call(path, {"operation": "off", "password": data["password"]})[0], 200)
            self.assertFalse(json.loads(self.call(path)[1])["enabled"])
        for role in ("viewer", "operator"):
            with patch.object(self.panel.auth, "get", return_value={"user": role, "role": role, "csrf": token}):
                self.assertEqual(self.call("/api/routing/devices")[0], 403)
                self.assertEqual(self.call(path, data)[0], 403)
                self.assertEqual(self.call("/api/routing/label", {"mac": mac, "name": "no"})[0], 403)

    def test_notification_secrets_and_report_permissions(self):
        from vless import integrations, notify
        self.assertEqual(self.call("/api/notify")[0], 401)
        self.assertEqual(self.call("/api/report/7")[0], 401)
        self.assertEqual(self.call("/api/channels/history")[0], 401)
        self.assertEqual(self.call("/api/v1/channels/history")[0], 401)
        self.headers["X-CSRF"] = self.login()
        settings = dict(url="https://notify.example/a-private-path", token="hidden_token", daily=False,
                        weekly=True, wan=False)
        request = dict(kind="ntfy", password=self.login_data["password"])
        self.assertEqual(self.call("/api/notify/set", dict(request, password="wrong", settings=settings))[0], 403)
        self.assertEqual(self.call("/api/notify/set", dict(request, settings=settings))[0], 200)
        self.assertNotIn(settings["url"].encode(), self.call("/api/notify")[1])
        self.assertEqual(self.call("/api/notify/test", request)[0], 200)
        self.assertEqual(notify.status(self.dir)["targets"]["ntfy"]["pending"], 1)
        self.assertNotIn(settings["token"].encode(), self.call("/api/notify")[1])
        self.assertNotIn(settings["token"].encode(), self.call("/api/events")[1])
        self.assertEqual(self.call("/api/notify/off", request)[0], 200)
        self.assertEqual(notify.status(self.dir)["targets"], {})
        telegram = dict(token="123456789:" + "a"*36, chat="123456789", wan=False, daily=False, weekly=False)
        notify.configure("telegram", telegram, self.dir)
        args = dict(mode="control", viewers="987654321", password=request["password"])
        status, content = self.call("/api/notify/bot", args)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(content)["bot"], {"mode": "control", "viewers": 1})
        self.assertNotIn(args["viewers"].encode(), content)
        self.assertNotIn(telegram["token"].encode(), content)
        timing=dict(kind="telegram", password=request["password"], at="09:25", clock="router", daily=True, weekly=True)
        self.assertEqual(self.call("/api/notify/schedule",timing)[0],200)
        self.assertEqual(self.call("/api/notify/mute",dict(password=request["password"],seconds=60,index=1))[0],200)
        self.assertEqual(json.loads(self.call("/api/notify")[1])["bot"]["mode"],"control")
        self.assertEqual(self.call("/api/notify/bot", dict(args, mode="off"))[0], 200)
        self.assertIn("processes", json.loads(self.call("/api/report/7")[1]))
        self.assertEqual(json.loads(self.call("/api/channels/history")[1])["profiles"], {})
        self.assertEqual(json.loads(self.call("/api/channels/history/30")[1])["step_seconds"], 86400)
        self.assertTrue(self.call("/api/channels/history/7.csv")[1].startswith(b"start_utc,until_utc,"))
        self.assertEqual(self.call("/api/channels/history/365.csv")[0], 404)
        self.cookie = ""
        token = integrations.issue("reader", "read", 1, self.dir)
        headers = {"Authorization": "Bearer " + token}
        self.assertNotIn("processes", json.loads(self.call("/api/v1/report/7", **headers)[1]))
        self.assertEqual(self.call("/api/v1/report/365", **headers)[0], 404)
        self.assertEqual(json.loads(self.call("/api/v1/channels/history", **headers)[1])["step_seconds"], 3600)
        self.assertTrue(self.call("/api/v1/channels/history/1.csv", **headers)[1].startswith(b"start_utc,"))
        self.assertEqual(json.loads(self.call("/api/v1/channels/history/7", **headers)[1])["days"], 7)
        self.assertEqual(self.call("/api/notify", **headers)[0], 401)

    def test_mqtt_requires_admin_password_and_separate_reboot_consent(self):
        from vless import mqtt
        self.assertEqual(self.call("/api/mqtt")[0], 401)
        self.headers["X-CSRF"] = self.login()
        fields = dict(mqtt.DEFAULTS, address="192.168.10.5", node="testnode", username="mqtttest",
                      password="broker-test-password", control=True)
        args = dict(settings=fields, password=self.login_data["password"])
        self.assertEqual(self.call("/api/mqtt/set", args)[0], 400)
        fields.pop("reboot")
        self.assertEqual(self.call("/api/mqtt/set", dict(args, password="wrong"))[0], 403)
        self.assertEqual(self.call("/api/mqtt/set", args)[0], 200)
        code, response = self.call("/api/mqtt")
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(response)["enabled"])
        self.assertFalse(json.loads(response)["settings"]["reboot"])
        self.assertNotIn(fields["password"].encode(), response)
        self.assertNotIn(fields["password"].encode(), self.call("/api/events")[1])
        self.assertEqual(self.call("/api/mqtt/set",dict(args,confirm_reboot=True))[0],400)
        path=self.dir/mqtt.FILE
        before=path.read_bytes()
        with patch.object(mqtt,"test",return_value={"ok":True}) as check:
            self.assertEqual(self.call("/api/mqtt/test",dict(args,confirm_reboot="REBOOT"))[0],400)
            self.assertEqual(self.call("/api/mqtt/test",args)[0],200)
            check.assert_called_once_with(dict(fields,reboot=False))
            self.assertEqual(before,path.read_bytes())
        edited = dict(fields, password="", interval=90)
        with patch.object(mqtt, "test", return_value={"ok":True}) as check:
            self.assertEqual(self.call("/api/mqtt/test", dict(args, settings=dict(edited, port=8884)))[0], 400)
            self.assertEqual(self.call("/api/mqtt/test", dict(args, settings=edited))[0], 200)
            check.assert_called_once_with(dict(fields, reboot=False, interval=90))
            self.assertEqual(before, path.read_bytes())
        self.assertEqual(self.call("/api/mqtt/set", dict(args, settings=edited))[0], 200)
        self.assertEqual(mqtt.settings(self.dir)["password"], fields["password"])
        self.assertNotIn(fields["password"].encode(), self.call("/api/mqtt")[1])
        self.assertEqual(self.call("/api/mqtt/set",dict(args,confirm_reboot="REBOOT"))[0],200)
        self.assertTrue(mqtt.settings(self.dir)["reboot"])
        self.assertEqual(self.call("/api/mqtt/off", {"password": args["password"]})[0], 200)
        self.assertFalse((self.dir / mqtt.FILE).exists())

    def test_rest_read_control_and_browser_separation(self):
        from vless import integrations, metrics
        self.headers["X-CSRF"] = self.login()
        new = dict(name="automation", scope="control", days=30, password=self.login_data["password"])
        self.assertEqual(self.call("/api/tokens/issue", dict(new, password="wrong"))[0], 403)
        status, response = self.call("/api/tokens/issue", new)
        self.assertEqual(status, 201)
        secret = json.loads(response)["token"]
        self.assertNotIn(secret.encode(), self.call("/api/access")[1])
        write = {"Authorization": "Bearer " + secret}
        read = {"Authorization": "Bearer " + integrations.issue("reader", "read", 30, self.dir)}
        legacy = {"Authorization": "Bearer " + metrics.issue_token(self.dir)}
        fields = {"id": "primary", "role": "backup", "rail": "wgclt1", "seconds": 300}
        status_path, path = "/api/v1/status", "/api/v1/priority"
        self.assertEqual(self.call(status_path, **write)[0], 401)
        browser = self.cookie
        self.cookie = ""
        self.headers.pop("Origin")
        self.headers.pop("X-CSRF")
        self.assertEqual(self.call(status_path, **legacy)[0], 401)
        for auth in (read, write):
            self.assertEqual(self.call(status_path, **auth)[0], 200)
            self.assertEqual(self.call("/api/v1/events", **auth)[0], 200)
            self.assertEqual(self.call("/metrics", **auth)[0], 200)
            self.assertEqual(self.call("/api/metrics", **auth)[0], 200)
            self.assertEqual(self.call("/api/status", **auth)[0], 401)
            self.assertEqual(self.call("/api/history", **auth)[0], 401)
            self.assertEqual(self.call("/api/tokens/issue", new, **auth)[0], 403)
            self.assertEqual(self.call("/api/v1/remove", fields, **auth)[0], 404)
        with patch("vless.profile_control.request") as operation:
            self.assertEqual(self.call(path, fields, **read)[0], 403)
            self.assertEqual(self.call(path, fields, **legacy)[0], 401)
            self.assertEqual(self.call(path, fields, Origin="https://elsewhere.test", **write)[0], 403)
            self.assertEqual(self.call(path, dict(fields, seconds=True), **write)[0], 400)
            operation.assert_not_called()
            self.assertEqual(self.call(path, fields, **write)[0], 202)
            fields.pop("seconds")
            self.assertEqual(self.call("/api/v1/restart", fields, **write)[0], 202)
            self.assertEqual(operation.call_count, 2)
        self.assertNotIn(secret.encode(), self.call("/api/v1/events", **read)[1])
        self.cookie = browser
        self.headers["Origin"] = self.origin
        self.headers["X-CSRF"] = json.loads(self.call("/api/status")[1])["csrf"]
        self.assertEqual(self.call("/api/tokens/revoke", dict(name=new["name"], password=new["password"]))[0], 200)
        self.cookie = ""
        self.assertEqual(self.call(status_path, **write)[0], 401)

    def test_extended_compat_is_a_separate_grant_and_never_opens_panel_routes(self):
        from vless import integrations, rest_details
        from test_links import MAIN, WS
        self.headers["X-CSRF"] = self.login()
        opts = dict(name="script", scope="control", days=10, extended=True, password=self.login_data["password"])
        self.assertEqual(self.call("/api/tokens/issue", opts)[0], 400)
        code, result = self.call("/api/tokens/issue", dict(opts, compat=True))
        self.assertEqual(code, 201)
        admin = {"Authorization": "Bearer " + json.loads(result)["token"]}
        plain = {"Authorization": "Bearer " + integrations.issue("compat", "control", 2, self.dir, compat=True)}
        read = {"Authorization": "Bearer " + integrations.issue("view", "read", 2, self.dir, compat=True, extended=True)}
        self.assertEqual(self.call("/api/system", **admin)[0], 401)
        self.cookie = ""
        self.headers.pop("Origin")
        self.headers.pop("X-CSRF")
        config.save(self.dir / "config.json", dict(rail="wgclt1", main=MAIN, backup=WS, check_target=4))
        for path in (*rest_details.READ, *rest_details.CONTROL):
            self.assertEqual(self.call(path, **plain)[0], 401, path)
        for path in rest_details.CONTROL:
            self.assertEqual(self.call(path, {}, **read)[0], 403, path)
        with patch("vless.tool_control.request", return_value={"update":False}) as check:
            code, payload = self.call("/api/update/check", {}, **admin)
            self.assertEqual((code, json.loads(payload)), (200, {"update":False}))
            check.assert_called_once_with("app-version", {})
            self.assertEqual(self.call("/api/bins/check",{"force":True},**admin)[0], 200)
            check.assert_called_with("core-version", {"force":True})
        self.assertEqual(self.call("/api/lists/update", {}, **admin)[0], 200)
        for name in ("settings", "settings/export", "tunnel/fields?name=main", "tunnel/revisions?name=backup",
                     "system", "lists", "speed", "logs?kind=audit&n=5", "update/log"):
            code, result = self.call("/api/" + name, **read)
            self.assertEqual(code, 200, (name, result))
            self.assertNotIn(b"vless://", result)
            self.assertNotIn(MAIN.partition("@")[2].split(":")[0].encode(), result)
        self.assertEqual(self.call("/api/history.csv?range=7d", **read)[0], 200)
        self.assertIn("text/csv", self.received["Content-Type"])
        self.assertEqual(self.call("/api/logs/file?kind=audit", **read)[0], 200)
        self.assertIn("text/plain", self.received["Content-Type"])
        for invalid in ("history.csv?range=24h&range=7d", "logs?kind=journal", "logs?file=custom",
                        "tunnel/revision?name=main&id=../config", "services?exec=test"):
            self.assertEqual(self.call("/api/" + invalid, **admin)[0], 400)
        for route in ("access", "status", "backup", "transfer/export", "xray", "notify", "mqtt", "vps/job"):
            self.assertNotEqual(self.call("/api/" + route, **admin)[0], 200)
        name, fields = "/api/tunnel/label", dict(name="main", label="Europe")
        self.assertEqual(self.call(name, fields, **read)[0], 403)
        self.assertEqual(self.call(name, fields, **plain)[0], 401)
        self.assertEqual(self.call(name, dict(fields, main="bad"), **admin)[0], 400)
        self.assertEqual(self.call(name, fields, **admin)[0], 200)
        self.assertEqual(json.loads(self.call("/api/routes", **read)[1])["labels"]["main"], "Europe")
        with patch("vless.tool_control.request") as request:
            request.return_value = dict(https_ms=52, failed_stages=["tcp_connect"], doh=True, secret="sensitive", mtu=1350)
            path = "/api/tunnel/test"
            self.assertEqual(self.call(path, dict(name="main", target="192.168.10.1"), **admin)[0], 400)
            self.assertEqual(self.call(path, dict(name="wan"), **admin)[0], 400)
            self.assertEqual(self.call(path, dict(name="main"), **read)[0], 403)
            with self.panel.updating:
                self.assertEqual(self.call(path, dict(name="main"), **admin)[0], 409)
            code, result = self.call(path, dict(name="main"), **admin)
            self.assertEqual(code, 200)
            self.assertNotIn(b"sensitive", result)
            self.assertEqual(json.loads(result)["https"][1], dict(target="8.8.8.8", ok=True, ms=52))
            request.assert_called_once_with("diagnose", dict(profile="primary", role="main"))
            config.save(self.dir / "config.json", dict(rail="wgclt1", main=MAIN, backup=WS, check_target=4,
                                                       compat_targets=["8.8.4.4", "1.0.0.1"]))
            code, result = self.call(path, dict(name="main"), **admin)
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(result)["https"][1]["target"], "custom-2")
            self.assertNotIn(b"8.8.4.4", result)
            self.assertNotIn(b"1.0.0.1", result)
        integrations.revoke("script", self.dir)
        self.assertEqual(self.call(name, fields, **admin)[0], 401)

    def test_compat_jobs_and_downloads_are_bound_to_the_issuing_token(self):
        from vless import integrations
        self.headers.pop("Origin")
        def key(name, scope="control"):
            token = integrations.issue(name, scope, 1, self.dir, compat=True, extended=True)
            return {"Authorization": "Bearer " + token}
        admin, other, read = key("script"), key("other"), key("watch", "read")
        path, report = "/api/tool", {"tool":"report"}
        self.assertEqual(self.call(path, report, **read)[0], 403)
        for invalid in ("switch-test", "dedup", "shell", "repair", "reboot", [], "self-reconnect"):
            self.assertEqual(self.call(path, {"tool":invalid}, **admin)[0], 400)
        self.assertEqual(self.call(path, dict(report, path="config.json"), **admin)[0], 400)
        with self.panel.updating:
            self.assertEqual(self.call(path, report, **admin)[0], 409)
        started, release = threading.Event(), threading.Event()
        def worker(kind, fields):
            started.set()
            release.wait(50)
            return dict(ok=False, secret="private", profiles=dict(primary=dict(
                checks=dict(guard_ipv6=False, hidden="private"), native_mode="ipv6")))
        with patch("vless.tool_control.request", side_effect=worker) as run:
            try:
                status, result = self.call(path, {"tool":"guard-check"}, **admin)
                self.assertEqual(status, 200)
                job = "/api/job?id="+json.loads(result)["job"]
                self.assertTrue(started.wait(5))
                self.assertFalse(json.loads(self.call(job, **admin)[1])["done"])
                self.assertEqual(self.call(job, **other)[0], 404)
                self.assertEqual(self.call(path, report, **admin)[0], 409)
            finally:
                release.set()
            self.assertTrue(self.panel.updating.acquire(timeout=10))
            self.panel.updating.release()
            run.assert_called_once_with("guard-check", {})
        data = json.loads(self.call(job, **admin)[1])
        self.assertTrue(data["done"] and data["rc"] == 1)
        self.assertNotIn("private", repr(data))
        self.assertIn("guard_ipv6=0", data["out"])
        self.assertIn("native=ipv6", data["out"])
        self.assertEqual(json.loads(self.call(job+"&from=4", **admin)[1])["out"], data["out"][4:])
        for suffix in ("&from=-1", "&from=x", "&id=x", "&from=1&from=1"):
            self.assertEqual(self.call(job+suffix, **admin)[0], 400)
        status, result = self.call(path, report, **admin)
        self.assertEqual(status, 200)
        self.assertTrue(self.panel.updating.acquire(timeout=10))
        self.panel.updating.release()
        job = "/api/job?id="+json.loads(result)["job"]
        row = json.loads(self.call(job, **admin)[1])
        self.assertEqual(row["rc"], 0)
        self.assertEqual(row["len"], len(row["out"]))
        download = "/api/report/file?name="
        filename = row["out"].strip()
        self.assertRegex(filename, r"^awg-report-[0-9]{8}-[0-9]{6}\.txt$")
        (self.dir / filename).write_text("private", encoding="ascii")
        self.assertEqual(self.call(download+filename, **other)[0], 404)
        self.assertEqual(self.call(download+filename, **read)[0], 404)
        for name in ("../config.json", "%2e%2e%2f"+filename, filename+"&name="+filename, "app"):
            self.assertEqual(self.call(download+name, **admin)[0], 400)
        status, data = self.call(download+filename, **admin)
        self.assertEqual(status, 200)
        self.assertIn(b"UDR-VLESS", data)
        self.assertNotIn(b"private", data)
        self.assertIn("attachment", self.received["Content-Disposition"])
        self.assertIn("text/plain", self.received["Content-Type"])
        with self.panel.compat_jobs.lock:
            for record in self.panel.compat_jobs.rows.values():
                record["expires"] = 0
        self.assertEqual(self.call(download+filename, **admin)[0], 404)
        self.assertEqual(self.call(job, **admin)[0], 404)
        integrations.revoke("script", self.dir)
        self.assertEqual(self.call(job, **admin)[0], 401)

    def test_rest_compat_explicit_paths_allow_shared_alias_without_ui_rights(self):
        from vless import integrations
        self.headers["X-CSRF"] = self.login()
        issue = dict(name="bridge", scope="control", days=None, compat=True, password=self.login_data["password"])
        self.assertEqual(self.call("/api/tokens/issue", issue)[0], 400)
        status, response = self.call("/api/tokens/issue", dict(issue, confirm_permanent="PERMANENT"))
        self.assertEqual(status, 201)
        admin = {"Authorization": "Bearer " + json.loads(response)["token"]}
        read = {"Authorization": "Bearer " + integrations.issue("ha", "read", 5, self.dir, compat=True)}
        self.assertEqual(self.call("/api/history", **read)[0], 401)
        self.cookie = ""
        self.headers.pop("Origin")
        self.headers.pop("X-CSRF")
        config.save(self.dir / "config.json", dict(rail="wgclt1", main="private-main", backup="private-backup",
                    display={"2": dict(alias="studio", label="Studio")}))
        config.save(self.dir / profiles.REGISTRY, {"2": dict(rail="wgclt2", enabled=True, shared=["backup", "main"])})
        for path in ("overview", "health", "live", "routes", "events?n=5", "report?days=1", "history",
                     "history?range=7d", "history?range=30d"):
            status, body = self.call("/api/" + path, **read)
            self.assertEqual(status, 200, path)
            self.assertNotIn(b"private-", body)
        self.assertEqual(json.loads(self.call("/api/routes", **read)[1])["routes"][1]["id"], "studio")
        self.assertEqual(self.call("/api/history?range=7d&range=24h", **read)[0], 400)
        self.assertEqual(self.call("/api/access", **admin)[0], 401)
        with patch("vless.profile_control.request") as request:
            path, fields = "/api/route/switch", dict(id="studio", tunnel="backup")
            self.assertEqual(self.call(path, fields, **read)[0], 403)
            self.assertEqual(self.call(path, dict(fields, rail="wgclt9"), **admin)[0], 400)
            self.assertEqual(self.call(path, dict(fields, tunnel="extra1"), **admin)[0], 400)
            self.assertEqual(self.call(path, fields, Origin="https://elsewhere.test", **admin)[0], 403)
            self.assertEqual(self.call("/api/tunnel/switch", {"name":"wan"}, **admin)[0], 400)
            request.assert_not_called()
            self.assertEqual(self.call(path, fields, **admin)[0], 200)
            self.assertEqual(request.call_args.args,
                             ("priority", dict(id="2", rail="wgclt2", role="backup", seconds=0, until_failure=True)))
            for name, body in (("switch", {"name":"backup"}), ("auto", {}), ("restart", {"name":"main"})):
                self.assertEqual(self.call("/api/tunnel/" + name, body, **admin)[0], 200)
            self.assertEqual(request.call_count, 4)
        integrations.revoke("bridge", self.dir)
        self.assertEqual(self.call("/api/overview", **admin)[0], 401)

    def test_metrics_token_is_scoped_and_revocable(self):
        from vless import metrics

        self.assertEqual(self.call("/metrics")[0], 401)
        token = metrics.issue_token(self.dir)
        self.assertNotIn(token, (self.dir / metrics.TOKEN_FILE).read_text())
        self.assertEqual((self.dir / metrics.TOKEN_FILE).stat().st_mode & 0o777, 0o600)
        auth = {"Authorization": f"Bearer {token}"}
        code, body = self.call("/metrics", **auth)
        self.assertEqual(code, 200)
        self.assertEqual(self.received["Content-Type"], "text/plain; version=0.0.4; charset=utf-8")
        self.assertIn(b'udr_vless_profile_enabled{profile="primary"} 0\n', body)
        code, body = self.call("/api/metrics", **auth)
        self.assertEqual(code, 200)
        self.assertFalse(json.loads(body)["profiles"]["primary"]["ready"])
        self.assertEqual(self.call("/api/status", **auth)[0], 401)
        self.assertEqual(self.call("/api/metrics?token=" + token)[0], 401)
        new_token = metrics.issue_token(self.dir)
        self.assertEqual(self.call("/metrics", **auth)[0], 401)
        self.assertEqual(self.call("/metrics", Authorization=f"Bearer {new_token}")[0], 200)
        metrics.revoke_token(self.dir)
        self.assertEqual(self.call("/metrics", Authorization=f"Bearer {new_token}")[0], 401)
        self.login()
        self.assertEqual(self.call("/api/metrics")[0], 401)

    def test_profile_panel_requires_session_and_csrf_and_hides_links(self):
        config.save(self.dir / "config.json", {"rail": "wgclt1"})
        config.save(self.dir / profiles.REGISTRY,
                    {"1": {"enabled": True, "rail": "wgclt2", "table": 179, "mark": "0x21680000",
                           "main": "private-link", "backup": "private-link"}})
        fields = {"id": "1", "rail": "wgclt2", "latency_limit_ms": 1000}
        self.assertEqual(self.call("/api/profiles")[0], 401)
        self.assertEqual(self.call("/api/profiles/quality", fields)[0], 401)
        csrf = self.login()
        with patch.object(config, "RUN", self.dir / "run"), \
                patch("vless.pbr.rails", return_value=["wgclt1", "wgclt2", "wgclt3"]):
            code, body = self.call("/api/profiles")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["rails"], ["wgclt3"])
        self.assertEqual(json.loads(body)["profiles"]["1"]["rail"], "wgclt2")
        self.assertNotIn(b"private-link", body)
        with patch("vless.profile_control.request") as request:
            self.assertEqual(self.call("/api/profiles/quality", fields)[0], 403)
            self.headers["X-CSRF"] = csrf
            with self.panel.updating:
                self.assertEqual(self.call("/api/profiles/quality", fields)[0], 409)
            request.assert_not_called()
            self.assertEqual(self.call("/api/profiles/quality", fields)[0], 200)
            request.assert_called_once_with("quality", fields)
            loss = dict(fields, loss_limit_pct=30)
            self.assertEqual(self.call("/api/profiles/quality", loss)[0], 200)
            request.assert_called_with("quality", loss)
        self.assertEqual(self.call("/api/profiles/quality", dict(loss, loss_limit_pct=True))[0], 400)
        path = "/api/profiles/restart-pause"
        request = dict(id="1", rail="wgclt2", role="main")
        with patch("vless.profile_control.request") as submit:
            self.assertEqual(self.call(path, request)[0], 400)
            self.assertEqual(self.call(path, dict(request, confirm=True, password="wrong"))[0], 403)
            submit.assert_not_called()
            self.assertEqual(self.call(path, dict(request, confirm=True, password=self.login_data["password"]))[0], 200)
            submit.assert_called_once_with("restart-pause", request)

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

    def test_nexus_requires_csrf_and_never_uses_vps_setup(self):
        from vless import access, nexus
        import secrets
        spec = dict(protocol="nexus", host="192.0.2.10", port=8443, token=secrets.token_urlsafe(32))
        url = "/api/nexus/probe"
        self.assertEqual(self.call(url, spec)[0], 401)
        csrf = self.login()
        self.assertEqual(self.call(url, spec)[0], 403)
        for role in ("operator","viewer"):
            self.assertFalse(access.permitted(role, True, url))
        self.headers["X-CSRF"] = csrf
        config.save(self.dir / "config.json", dict(rail="wgclt2", table=179, mark="0x21660000/0x3ffe0000", wan="eth3"))
        seen = {"transport":"h3", "protocol":"connect-ip", "rtt_ms":4, "ipv6":True, "mtu":1280}
        with patch.object(nexus,"probe",return_value=seen) as probe:
            code, raw = self.call(url, spec)
            self.assertEqual(code,200)
            self.assertEqual(json.loads(raw),seen)
            probe.assert_called_once_with(self.dir,nexus.encode(spec),"eth3",spec["host"])
        for endpoint, body in ((url,dict(spec,insecure=True)), (url,dict(spec, token="invalid")),
                               ("/api/configure",dict(main=nexus.encode(spec), single=True)),
                               ("/api/vps/setup",dict(main=spec,single=True))):
            code, raw = self.call(endpoint,body)
            self.assertEqual(code,400)
            self.assertNotIn(spec["token"].encode(),raw)
        self.configure.assert_not_called()
        self.assertEqual(self.call("/api/configure",dict(main=spec,single=True))[0],200)
        self.configure.assert_called_once_with(nexus.encode(spec),"",single=True,verify_nexus=self.panel.verify_nexus)
        for file in self.dir.glob("*.json*"):
            self.assertNotIn(spec["token"].encode(),file.read_bytes())
            self.assertNotIn(nexus.encode(spec).encode(),file.read_bytes())

    def test_vpn_discovery_requires_a_session_and_only_reads(self):
        path = "/api/routing/vpn-subnets"
        rows = [{"cidr": "10.9.0.2/32", "interface": "tlprt0", "kind": "teleport",
                 "configured": False}]
        with patch.object(web.routing, "discover_vpn_subnets", return_value=rows) as discovery:
            self.assertEqual(self.call(path)[0], 401)
            discovery.assert_not_called()
            self.login()
            code, body = self.call(path)
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(body), {"subnets": rows})
            discovery.assert_called_once_with(self.dir)
            self.configure.assert_not_called()

    def test_totp_enrollment_replay_and_new_session(self):
        from vless import access
        self.headers["X-CSRF"] = self.login()
        password = {"password": self.login_data["password"]}
        with patch.object(access.time, "time", return_value=2000000000) as now:
            self.assertEqual(self.call("/api/totp/begin", {})[0], 400)
            status, response = self.call("/api/totp/begin", password)
            self.assertEqual(status, 200)
            secret = json.loads(response)["secret"]
            self.assertEqual(json.loads(response)["user"], self.login_data["user"])
            self.assertEqual(json.loads(response)["expires_in"], 300)
            self.assertIn("no-store", self.received["Cache-Control"])
            self.assertIn(b"totpMatrix", self.call("/totp.js")[1])
            self.assertIn(b"VlessDraft", self.call("/link_editor.js")[1])
            self.assertNotIn(secret.encode(), self.call("/api/access")[1])
            def fresh():
                return access.totp(secret, int(now.return_value) // 30)
            code = fresh()
            self.assertEqual(self.call("/api/totp/finish", {"code": "none"})[0], 400)
            self.assertEqual(self.call("/api/totp/finish", {"code": code})[0], 200)
            self.assertEqual(self.call("/api/access")[0], 401)
            self.assertEqual(self.call("/api/login", self.login_data)[0], 401)
            self.assertEqual(self.call("/api/login", dict(self.login_data, code=code))[0], 401)
            now.return_value += 30
            self.login_data["code"] = fresh()
            self.headers["X-CSRF"] = self.login()
            self.assertNotIn(secret.encode(), self.call("/api/access")[1])
            self.assertEqual(self.call("/api/totp/disable", dict(password, code=fresh()))[0], 400)
            now.return_value += 30
            self.assertEqual(self.call("/api/totp/disable", dict(password, code=fresh()))[0], 200)
            self.assertEqual(self.call("/api/status")[0], 401)
            self.assertNotIn(secret.encode(), (self.dir / access.USERS).read_bytes())
            self.login_data.pop("code")
            self.login()
            self.assertNotIn(secret.encode(), self.call("/api/events")[1])

    def test_switch_certificates_and_fallback(self):
        import socket
        from vless import certificates
        root = self.dir / "core"
        root.mkdir()
        subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-x509", "-nodes", "-days", "1",
                        "-subj", "/CN=router.example", "-addext", "subjectAltName=DNS:router.example",
                        "-keyout", "unifi-core.key", "-out", "unifi-core.crt"], cwd=root,
                       check=True, capture_output=True)
        local_key = (self.dir / "web.key").read_bytes()
        original_host = self.panel.host
        self.headers["X-CSRF"] = self.login()
        url = "/api/certificate"
        args = dict(mode="unifi", hostname="router.example", password=self.login_data["password"])
        with patch.object(certificates, "DIRECTORY", root):
            self.assertEqual(self.call(url, dict(args, password="wrong"))[0], 403)
            for bad in ("", "evil.example", "127.0.0.1", "https://router.example", [], "a:b"):
                self.assertEqual(self.call(url, dict(args, hostname=bad))[0], 400)
            self.assertEqual(self.call(url, dict(args, mode="unifi-direct"))[0], 400)
            self.assertEqual(self.panel.host, original_host)
            self.assertFalse((self.dir / certificates.FILE).exists())
            response, data = self.call(url, args)
            self.assertEqual(response, 200)
            self.assertEqual(json.loads(data)["host"], "router.example:" + str(self.panel.server_port))
            self.assertEqual(local_key, (self.dir / "web.key").read_bytes())
            self.headers["Origin"] = "https://" + self.panel.host
            self.tls = ssl.create_default_context(cafile=str(root / "unifi-core.crt"))
            local = socket.getaddrinfo("127.0.0.1", self.panel.server_port, type=socket.SOCK_STREAM)
            with patch.object(socket, "getaddrinfo", return_value=local):
                self.assertEqual(self.call("/api/status")[0], 401)
                self.headers["X-CSRF"] = self.login()
                self.assertEqual(self.call("/api/status", Host=original_host)[0], 421)
                with patch.object(certificates, "DIRECTORY", self.dir / "missing"):
                    with web._Panel("127.0.0.1", 0, self.dir, self.status, self.configure) as second:
                        self.assertEqual(second.certificate["mode"], "local")
                self.assertEqual(self.call(url, dict(args, hostname="", mode="local"))[0], 200)
                self.assertEqual(self.panel.host, original_host)

    @staticmethod
    def _issue(root, name="router.example"):
        subprocess.run(["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-x509", "-nodes", "-days", "1", "-subj", "/CN=" + name, "-addext",
                        "subjectAltName=DNS:" + name, "-keyout", "unifi-core-direct.key",
                        "-out", "unifi-core-direct.crt"], cwd=root, check=True, capture_output=True)

    def test_automatic_unifi_renewal_rotates_only_after_validating_the_full_pair(self):
        import socket
        from vless import certificates
        root = self.dir / "core"
        root.mkdir()
        self._issue(root)
        cert, key = root / "unifi-core-direct.crt", root / "unifi-core-direct.key"
        local_pair = tuple((self.dir / f).read_bytes() for f in ("web.key", "web.crt"))
        selected = certificates.choice("unifi-direct", "router.example")
        addr = socket.getaddrinfo("127.0.0.1", self.panel.server_port, type=socket.SOCK_STREAM)
        with patch.object(certificates, "DIRECTORY", root), patch.object(socket, "getaddrinfo", return_value=addr):
            self.panel.change_certificate(selected)
            self.headers["Origin"] = "https://" + self.panel.host
            self.tls = ssl.create_default_context(cafile=str(cert))
            self.login()
            first = self.panel.tls
            self.panel._renew_certificate()
            self.assertIs(self.panel.tls, first)
            self.assertEqual(self.call("/api/status")[0], 200)
            metadata = json.loads(self.call("/api/access")[1])["certificate_status"]
            self.assertEqual(metadata["state"], "active")
            self.assertGreater(metadata["expires"], 0)
            self.assertEqual(metadata["selected"], selected)

            old_key = key.read_bytes()
            self._issue(root, "other.example")
            self.panel._renew_certificate()
            self.assertEqual(self.panel.certificate_state, "retry")
            self._issue(root)
            next_key = key.read_bytes()
            key.write_bytes(old_key)
            self.panel._renew_certificate()
            self.assertIs(self.panel.tls, first)
            self.assertEqual(self.call("/api/status")[0], 200)
            key.write_bytes(next_key)
            held = http.client.HTTPSConnection(self.panel.host, context=self.tls, timeout=5)
            self.addCleanup(held.close)
            held.connect()
            self.panel._renew_certificate()
            self.assertNotEqual(self.panel.tls.udr_fingerprint, first.udr_fingerprint)
            held.request("GET", "/api/status")
            self.assertEqual(held.getresponse().status, 421)
            self.tls = ssl.create_default_context(cafile=str(cert))
            self.assertEqual(self.call("/api/status")[0], 401)
            self.assertFalse(self.panel.auth.sessions)
            self.assertFalse(self.panel.auth.store.file.exists())
            self.login()
            self.assertEqual(tuple((self.dir / f).read_bytes() for f in ("web.key", "web.crt")), local_pair)

    def test_recover_unifi_after_start_and_avoid_stale_renewal(self):
        from vless import certificates
        root = self.dir / "core"
        root.mkdir()
        selected = certificates.choice("unifi-direct", "router.example")
        config.save(self.dir / certificates.FILE, selected)
        with patch.object(certificates, "DIRECTORY", root), \
                web._Panel("127.0.0.1", 0, self.dir, self.status, self.configure) as second:
            self.assertEqual(second.certificate_state, "fallback")
            self.assertEqual(second.certificate["mode"], "local")
            self._issue(root)
            second.certificate_check = 0
            second.service_actions()
            second.certificate_worker.join(6)
            self.assertFalse(second.certificate_worker.is_alive())
            self.assertEqual(second.certificate, selected)
            self.assertEqual(second.certificate_state, "active")
            self.assertTrue(second.host.startswith("router.example:"))
            previous = second.tls
            self._issue(root)
            config.save(self.dir / certificates.FILE, certificates.choice("local"))
            second._renew_certificate()
            self.assertIs(second.tls, previous)
            self.assertEqual(certificates.read(self.dir)["mode"], "local")
            second.change_certificate(certificates.choice("local"))
            worker = second.certificate_worker
            second.certificate_check = 0
            second.service_actions()
            self.assertIs(second.certificate_worker, worker)

    @staticmethod
    def _port():
        import socket
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            return sock.getsockname()[1]

    def _read_port(self, host, path="/", **headers):
        probe = http.client.HTTPSConnection(host, context=self.tls, timeout=5)
        try:
            probe.request("GET", path, headers=headers)
            response = probe.getresponse()
            self.assertIsNone(response.headers.get("Set-Cookie"))
            return response.status, response.read()
        finally:
            probe.close()

    def test_change_port_requires_a_code_obtained_from_the_new_listener(self):
        import socket
        old = self.panel.server_port
        previous = dict(bind="127.0.0.1", port=old)
        config.save(self.dir / "web.json", previous)
        self.headers["X-CSRF"] = self.login()
        port = self._port()
        fields = dict(port=port, password=self.login_data["password"])
        self.assertEqual(self.call("/api/port/check", dict(fields, password="wrong"))[0], 403)
        for role in ("viewer", "operator"):
            for action in ("check", "cancel", "confirm"):
                self.assertFalse(web.access.permitted(role, True, "/api/port/" + action))
        config.save(self.dir / web.certificates.FILE, web.certificates.choice("unifi", "router.example"))
        self.assertEqual(self.call("/api/port/check", fields)[0], 400)
        config.save(self.dir / web.certificates.FILE, web.certificates.choice("local"))
        self.assertEqual(self.call("/api/port/check", fields, **{"X-CSRF":""})[0], 403)
        self.assertEqual(self.call("/api/port/check", dict(fields, bind="0.0.0.0"))[0], 400)
        for invalid in (old, 80, 65536, True, "8443"):
            self.assertEqual(self.call("/api/port/check", dict(fields, port=invalid))[0], 400)
        with socket.socket() as busy:
            busy.bind(("127.0.0.1", port))
            busy.listen(1)
            self.assertEqual(self.call("/api/port/check", fields)[0], 400)
        status, content = self.call("/api/port/check", fields)
        self.assertEqual(status, 200)
        reply = json.loads(content)
        self.assertEqual(set(reply), {"host", "seconds"})
        host = reply["host"]
        self.assertEqual(host, f"127.0.0.1:{port}")
        self.assertEqual(self.call("/api/status")[0], 200)
        self.assertFalse(self.panel.port_trial.verify_request(None, ("127.0.0.2", 1234)))
        self.assertEqual(self._read_port(host, "/api/status")[0], 404)
        self.assertEqual(self._read_port(host, Host=self.panel.host)[0], 404)
        trial = self.panel.port_trial
        self.assertEqual(self.call("/api/port/confirm", {"code":trial.pin})[0], 400)
        code, proof = self._read_port(host)
        self.assertEqual(code, 200)
        self.assertRegex(proof, rb"^[0-9]{6}\n$")
        self.assertEqual(config.read(self.dir / "web.json"), previous)
        self.assertEqual(self.call("/api/port/confirm", {"code":proof.decode().strip()})[0], 200)
        self.assertEqual(self.panel.host, host)
        self.headers["Origin"] = "https://" + host
        self.assertEqual(self.call("/api/status")[0], 401)
        self.assertEqual(config.read(self.dir / "web.json"), dict(previous, port=port))
        self.login()
        self.assertEqual(json.loads(self.call("/api/access")[1])["port"], port)
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", old), timeout=1).close()

    def test_port_expiry_cancel_and_conflicting_updates_keep_the_current_listener(self):
        old = self.panel.host
        target = self.dir / "web.json"
        previous = dict(bind="127.0.0.1", port=self.panel.server_port)
        config.save(target, previous)
        self.headers["X-CSRF"] = self.login()
        for case in ("cancel", "expiry", "conflict", "attempts", "session"):
            fields = dict(port=self._port(), password=self.login_data["password"])
            status, content = self.call("/api/port/check", fields)
            self.assertEqual(status, 200)
            trial = self.panel.port_trial
            host = json.loads(content)["host"]
            proof = self._read_port(host)[1].decode().strip()
            if case == "cancel":
                self.assertEqual(self.call("/api/port/cancel", {})[0], 200)
            elif case == "expiry":
                trial.deadline = 0
            elif case == "conflict":
                config.save(target, dict(previous, port=9999))
            elif case == "attempts":
                for _ in range(3):
                    self.assertEqual(self.call("/api/port/confirm", {"code":"invalid"})[0], 400)
            elif case == "session":
                self.headers["X-CSRF"] = self.login()
            self.assertEqual(self.call("/api/port/confirm", {"code":proof})[0], 400)
            self.assertEqual(self.panel.host, old)
            if case == "conflict":
                self.assertEqual(config.read(target)["port"], 9999)
                config.save(target, previous)
            self.assertEqual(config.read(target), previous)
            self.assertEqual(self.call("/api/status")[0], 200)

    def test_xray_jobs_are_confirmed_and_have_no_arbitrary_paths(self):
        path = "/api/xray"
        fields = {"operation": "update", "expected": "a" * 64, "version": "27.1.1"}
        self.assertEqual(self.call(path)[0], 401)
        csrf = self.login()
        self.assertEqual(self.call(path, fields)[0], 403)
        self.headers["X-CSRF"] = csrf
        with patch("vless.profile_control.request") as request:
            self.assertEqual(self.call("/api/profiles/xray", fields)[0], 400)
            self.assertEqual(self.call("/api/profiles/drift", {})[0], 400)
            self.assertEqual(self.call(path, fields)[0], 403)
            self.assertEqual(self.call(path, dict(fields, archive="/etc/passwd"))[0], 400)
            self.assertEqual(self.call(path, dict(fields, operation="recover"))[0], 400)
            self.assertEqual(self.call(path, dict(fields, version="--unsafe"))[0], 400)
            request.assert_not_called()
            self.assertEqual(self.call(path, dict(fields, password=self.login_data["password"]))[0], 202)
            request.assert_called_once_with("xray", fields, timeout=20)
            request.reset_mock()
            self.assertEqual(self.call(path, dict(fields, operation="latest", version=None))[0], 202)
        with patch("vless.core_jobs.status", return_value={"pending": True}):
            self.assertTrue(json.loads(self.call(path)[1])["pending"])

    def test_app_updates_require_confirmed_admin_and_do_not_forward_password(self):
        from vless import update_log
        path = "/api/update"
        data = dict(operation="apply", channel="candidate", version="1.6.0-rc.30",
                    expected="a" * 64, sha256="b" * 64)
        self.assertEqual(self.call(path)[0], 401)
        self.assertEqual(self.call("/api/update/log")[0], 401)
        self.assertEqual(self.call("/api/system")[0], 401)
        self.headers["X-CSRF"] = self.login()
        with update_log.operation(self.dir, "app", "check"):
            update_log.step("metadata")
        status, content = self.call("/api/update/log")
        self.assertEqual(status, 200)
        self.assertIn(b"app check metadata", content)
        self.assertEqual(self.received["Content-Disposition"], 'attachment; filename="udr-vless-update.txt"')
        self.assertIn("text/plain", self.received["Content-Type"])
        with patch("vless.system_info.summary", return_value={"app": "1.6.0-rc.30"}):
            self.assertEqual(json.loads(self.call("/api/system")[1])["app"], "1.6.0-rc.30")
        with patch("vless.profile_control.request") as request:
            self.assertEqual(self.call("/api/profiles/app-update", data)[0], 400)
            self.assertEqual(self.call(path, data)[0], 403)
            self.assertEqual(self.call(path, dict(data, path="/tmp/archive"))[0], 400)
            self.assertEqual(self.call(path, dict(data, operation="check", version=None, sha256="bad"))[0], 400)
            request.assert_not_called()
            self.assertEqual(self.call(path, dict(data, password=self.login_data["password"]))[0], 202)
            request.assert_called_once_with("app-update", data, timeout=20)
            request.reset_mock()
            self.assertEqual(self.call(path, dict(data, operation="check", version=None, sha256=None))[0], 202)
        with patch("vless.app_jobs.status", return_value={"current": "1.6.0-rc.30"}):
            self.assertEqual(json.loads(self.call(path)[1])["current"], "1.6.0-rc.30")

    def test_link_preview_is_admin_only_read_only_and_redacted(self):
        from vless import access

        path = "/api/links/preview"
        link = "vless://11111111-2222-3333-4444-555555555555@node.test:443?security=tls&path=/private#secret"
        request = dict(profile="primary", role="main", link=link)
        self.assertEqual(self.call(path, request)[0], 401)
        csrf = self.login()
        self.assertEqual(self.call(path, request)[0], 403)
        self.headers["X-CSRF"] = csrf
        self.assertEqual(self.call(path, request, Origin="null")[0], 403)
        self.assertEqual(self.call(path)[0], 404)
        code, result = self.call(path, request)
        self.assertEqual(code, 200)
        self.assertEqual(self.received["Cache-Control"], "no-store")
        self.assertEqual(json.loads(result)["draft"]["host"], "node.test")
        for value in (b"secret", b"private", b"555555555555", b"vless://"):
            self.assertNotIn(value, result)
        for data in (dict(request, link="vless://secret@a:b"), dict(request, role=[]),
                     dict(request, profile={}), dict(request, apply=True), dict(request, link="x" * 8193)):
            code, result = self.call(path, data)
            self.assertEqual(code, 400)
            self.assertNotIn(b"secret", result)
        for role in ("viewer", "operator"):
            pwd = "subscriber-test-01"
            access.set_user(role, role, pwd, self.dir)
            self.assertEqual(self.call("/api/login", dict(user=role, password=pwd))[0], 200)
            self.cookie = self.received["Set-Cookie"].split(";")[0]
            self.headers["X-CSRF"] = json.loads(self.call("/api/status")[1])["csrf"]
            self.assertEqual(self.call(path, request)[0], 403)
        self.configure.assert_not_called()

    def test_single_configure_is_explicit(self):
        self.headers["X-CSRF"] = self.login()
        fields = dict(main="vless://fixture", backup="", single=True)
        for bad in (dict(fields, single=1), dict(fields, backup="not-empty"), dict(fields, extra=1)):
            self.assertEqual(self.call("/api/configure", bad)[0], 400)
        self.configure.assert_not_called()
        self.assertEqual(self.call("/api/configure", fields)[0], 200)
        self.configure.assert_called_once_with(fields["main"], "", single=True)
        for bad in (dict(fields, same_ip=True), dict(backup="vless://fixture", same_ip=1)):
            self.assertEqual(self.call("/api/configure", bad)[0], 400)
        self.assertEqual(self.call("/api/configure", dict(backup="vless://fixture", same_ip=True))[0], 200)
        self.configure.assert_called_with("", "vless://fixture", same_ip=True)

    def test_chain_admin_only_and_password_confirmed(self):
        path = "/api/chain"
        fields = dict(profile="1", current="b" * 64, action="append", mtu=1350, link="vless://fixture")
        self.assertEqual(self.call(path)[0], 401)
        token = self.login()
        self.assertEqual(self.call(path, fields)[0], 403)
        self.headers["X-CSRF"] = token
        with patch("vless.chain.listing", return_value={}), patch("vless.chain.edit") as edit:
            self.assertEqual(json.loads(self.call(path)[1]), {"profiles": {}})
            self.assertEqual(self.call("/api/profiles/chain", fields)[0], 400)
            self.assertEqual(self.call(path, fields)[0], 403)
            self.assertEqual(self.call(path, dict(fields, action="enable"))[0], 400)
            edit.assert_not_called()
            self.assertEqual(self.call(path, dict(fields, password=self.login_data["password"]))[0], 200)
            edit.assert_called_once_with(fields, self.dir)
        self.assertNotIn(b"fixture", (self.dir / "events.jsonl").read_bytes())

    def test_ipv6_modes_are_admin_only_and_password_confirmed(self):
        path = "/api/ipv6"
        fields = dict(profile="primary", mode="route", current="b" * 64)
        self.assertEqual(self.call(path)[0], 401)
        token = self.login()
        self.assertEqual(self.call(path, fields)[0], 403)
        self.headers["X-CSRF"] = token
        with patch("vless.profile_control.request", return_value={"profiles": {}}) as check:
            self.assertEqual(json.loads(self.call(path)[1]), {"profiles": {}})
            check.assert_called_once_with("ipv6-status", {}, timeout=15)
            check.reset_mock()
            self.assertEqual(self.call("/api/profiles/ipv6", fields)[0], 400)
            self.assertEqual(self.call(path, fields)[0], 403)
            self.assertEqual(self.call(path, dict(fields, mode="direct"))[0], 400)
            check.assert_not_called()
            self.assertEqual(self.call(path, dict(fields, password=self.login_data["password"]))[0], 200)
            check.assert_called_once_with("ipv6", fields, timeout=20)

    def test_router_preview_uses_admin_mailbox(self):
        path = "/api/routing/router-preview"
        self.assertEqual(self.call(path)[0], 401)
        self.headers["X-CSRF"] = self.login()
        with patch("vless.profile_control.request", return_value={"profiles": {}}) as check:
            self.assertEqual(json.loads(self.call(path)[1]), {"profiles": {}})
            check.assert_called_once_with("router-preview", {}, timeout=15)
            self.assertEqual(self.call(path, {})[0], 404)

    def test_password_archive_https_reauthentication_binary_and_no_secret_in_reports(self):
        from vless import backup_password, profile_control
        if not backup_password.available():
            self.skipTest("optional password backup library")
        path = "/api/backup"
        password = self.login_data["password"]
        phrase = "only for this test archive"
        fields = dict(action="once-password", expected="off", confirm=True, password=password, passphrase=phrase)
        self.headers["X-CSRF"] = self.login()
        config.save(self.dir / "config.json",
                    {"rail": "wgclt1", "table": 178, "mark": "0x21640000/0x3ffe0000", "wan": "eth3"})
        runtime = self.dir / "run"
        runtime.mkdir()
        with patch.object(config, "BASE", self.dir), patch.object(config, "RUN", runtime), \
                patch.object(profile_control, "request", side_effect=lambda op, args, **kw:
                             profile_control._apply(op, args)) as worker:
            self.assertEqual(self.call(path, dict(fields, password="invalid"))[0], 403)
            self.assertEqual(self.call(path, dict(fields, passphrase=password))[0], 400)
            self.assertEqual(self.call(path, dict(fields, confirm=False))[0], 400)
            worker.assert_not_called()
            code, data = self.call(path, fields)
            self.assertEqual(code, 200, data)
            self.assertNotIn(phrase.encode(),data)
            self.assertNotIn("password",worker.call_args.args[1])
            row, = json.loads(self.call(path,dict(action="catalog",expected="off",page=0))[1])["items"]
            self.assertTrue(row["password_format"])
            code, raw = self.call(path,dict(action="download",confirm=True,expected="off",id=row["id"],password=password))
            self.assertEqual(code,200,raw[:64])
            self.assertEqual(self.received["Content-Type"],"application/octet-stream")
            self.assertIn(".udrbak",self.received["Content-Disposition"])
            self.assertTrue(backup_password.envelope(raw))
            self.assertNotIn(phrase.encode(),self.call("/api/events")[1])
            schedule = dict(fields, action="set-password", hours=48, keep=4)
            for change in (dict(confirm=False), dict(passphrase=password), dict(passphrase="short"),
                           dict(hours=True), dict(keep=0), dict(recipient="unwanted")):
                self.assertEqual(self.call(path, dict(schedule, **change))[0], 400)
            code, data = self.call(path, schedule)
            if not backup_password.schedule_available():
                self.assertEqual(code, 400, data)
                return
            self.assertEqual(code, 200, data)
            self.assertNotIn(phrase.encode(), data)
            self.assertNotIn(b"keybox", data)
            view = json.loads(data)
            self.assertEqual(view["format"], "udrbak")
            self.assertEqual(view["udrbak_support"], backup_password.capabilities())
            run = dict(action="run", confirm=True, expected=view["revision"], password=password)
            self.assertEqual(self.call(path, run)[0], 200)
            item = next(r for r in json.loads(self.call(path, dict(action="catalog", expected=view["revision"], page=0))[1])["items"]
                        if not r["manual"])
            code, data = self.call(path, dict(run, action="inspect-password", passphrase=phrase, id=item["id"]))
            self.assertEqual(code, 200, data)
            self.assertNotIn(phrase.encode(), data)
            code, raw = self.call(path, dict(run, action="download", id=item["id"]))
            self.assertEqual(code, 200)
            self.assertTrue(raw.startswith(backup_password.AUTO))
            self.assertNotIn(phrase.encode(), self.call("/api/events")[1])

    def test_backup_rechecks_roles_password_and_certificate_before_worker(self):
        from vless import backup_schedule as schedule, profile_control

        path = "/api/backup"
        pem = (self.dir / "web.crt").read_text()
        fields = dict(action="set", hours=168, keep=7, expected="off", confirm=True,
                      recipient=pem.replace("\n", "\r\n"), fingerprint=schedule._fingerprint(pem))
        self.assertEqual(self.call(path)[0], 401)
        token = self.login()
        self.assertEqual(self.call(path, fields)[0], 403)
        self.headers["X-CSRF"] = token
        password = self.login_data["password"]
        config.save(self.dir / "config.json",
                    {"rail": "wgclt1", "table": 178, "mark": "0x21640000/0x3ffe0000", "wan": "eth3"})
        runtime = self.dir / "run"
        runtime.mkdir()
        with patch.object(config, "BASE", self.dir), patch.object(config, "RUN", runtime), \
                patch.object(profile_control, "request", side_effect=lambda op, args, **kw:
                             profile_control._apply(op, args)) as worker:
            self.assertEqual(self.call(path, dict(fields, password="invalid"))[0], 403)
            for change in (dict(recipient=pem + "-----BEGIN PRIVATE KEY-----"),
                           dict(recipient="/local/path"), dict(fingerprint="f" * 64),
                           dict(confirm=1), dict(action="status"), dict(hours=True), dict(keep=91),
                           dict(target="anything"), dict(key="secret")):
                self.assertEqual(self.call(path, dict(fields, password=password, **change))[0], 400)
            worker.assert_not_called()
            self.assertFalse(json.loads(self.call(path)[1])["enabled"])
            code, data = self.call(path, dict(fields, password=password))
            self.assertEqual(code, 200, data)
            self.assertNotIn(b"CERTIFICATE", data)
            self.assertNotIn(b"directory", data)
            self.assertNotIn(b"password", data)
            self.assertEqual(worker.call_args.args, ("backup", fields))
            active = json.loads(data)
            self.assertEqual(active["recipient_sha256"], fields["fingerprint"])
            self.assertEqual(active["hours"], 168)
            run = dict(action="run", confirm=True, expected=active["revision"], password=password)
            self.assertEqual(self.call(path, dict(run, expected="off"))[0], 400)
            self.assertEqual(self.call(path, dict(run, confirm=False))[0], 400)
            code, data = self.call(path, run)
            self.assertEqual(code, 200, data)
            self.assertTrue(json.loads(data)["verified_at_creation"])
            catalog = dict(action="catalog", page=0, expected=active["revision"])
            item = json.loads(self.call(path, catalog)[1])["items"][0]
            take = dict(action="download", expected=active["revision"], confirm=True, id=item["id"])
            self.assertEqual(self.call(path, take)[0], 400)
            code, cipher = self.call(path, dict(take,password=password))
            self.assertEqual(code, 200)
            self.assertEqual(self.received["Content-Type"], "application/pkcs7-mime")
            self.assertIn("attachment",self.received["Content-Disposition"])
            self.assertEqual(__import__("hashlib").sha256(cipher).hexdigest(), item["sha256"])
            code, data = self.call(path, dict(action="check", expected=active["revision"]))
            self.assertEqual(code, 200, data)
            self.assertRegex(json.loads(data)["check"]["sha256"], "^[0-9a-f]{64}$")
            self.assertNotIn(str(self.dir).encode(), data)
            from vless import notify
            notify.configure("telegram", dict(chat="4567890", token="1234567:" + "f" * 36, wan=False,
                                              daily=False, weekly=False), self.dir)
            chat = dict(run, action="telegram-on", chat="4567890")
            for invalid in (dict(chat="-4567890"), dict(chat="1234567"), dict(expected="off"), dict(confirm=False)):
                self.assertEqual(self.call(path, dict(chat, **invalid))[0], 400)
            self.assertEqual(self.call(path, dict(chat, password="invalid"))[0], 403)
            code, data = self.call(path, chat)
            self.assertEqual(code, 200, data)
            self.assertTrue(json.loads(data)["telegram"]["enabled"])
            self.assertEqual(json.loads(data)["telegram"]["pending"], 0)
            self.assertNotIn(b"4567890", data)
            self.assertFalse(json.loads(self.call(path, dict(run, action="telegram-off"))[1])["telegram"]["enabled"])
            self.assertEqual(self.call(path, dict(run, action="off", expected="off"))[0], 400)
            self.assertFalse(json.loads(self.call(path, dict(run, action="off"))[1])["enabled"])
            self.assertEqual(len(list((self.dir / "backups" / "scheduled").glob("*.cms"))), 1)

    def test_wan_requires_password_ack_and_csrf(self):
        path = "/api/wan-fallback"
        data = dict(profile="primary", current="b" * 64, allowed=True, confirm_direct=True)
        self.assertEqual(self.call(path)[0], 401)
        token = self.login()
        self.assertEqual(self.call(path, data)[0], 403)
        self.headers["X-CSRF"] = token
        with patch("vless.profile_control.request") as request, patch("vless.wan.listing", return_value={"1": {}}):
            self.assertEqual(json.loads(self.call(path)[1]), {"profiles": {"1": {}}})
            self.assertEqual(self.call("/api/profiles/wan-fallback", data)[0], 400)
            self.assertEqual(self.call(path, data)[0], 403)
            self.assertEqual(self.call(path, dict(data, confirm_direct=False))[0], 400)
            request.assert_not_called()
            self.assertEqual(self.call(path, dict(data, password=self.login_data["password"]))[0], 200)
            request.assert_called_once_with("wan-fallback", data, timeout=20)

    def test_traffic_mode_is_interactive_admin_only_and_never_relays_the_password(self):
        path = "/api/traffic-mode"
        plan = dict(mode="vpn", rails=["wgclt1"], wan="eth3", disabled=0, expected="d"*64)
        change = dict(mode="direct", confirm_direct=True, expected=plan["expected"])
        fields = dict(change, password=self.login_data["password"])
        self.assertEqual(self.call(path)[0], 401)
        token = self.login()
        self.assertEqual(self.call(path, fields)[0], 403)
        self.headers["X-CSRF"] = token
        with patch("vless.profile_control.request", return_value=plan) as request:
            self.assertEqual(self.call(path, Authorization="Bearer fixture")[0], 403)
            self.assertEqual(self.call(path, fields, Authorization="Bearer fixture")[0], 403)
            self.assertEqual(self.call(path, change)[0], 400)
            for modified in (dict(confirm_direct=1), dict(extra=1), dict(expected="short"), dict(mode="vpn")):
                self.assertEqual(self.call(path, dict(fields, **modified))[0], 400)
            self.assertEqual(self.call(path, dict(fields, password="wrong"))[0], 403)
            self.panel.tool_job["running"] = True
            self.assertEqual(self.call(path, fields)[0], 409)
            self.panel.tool_job["running"] = False
            request.assert_not_called()
            self.assertEqual(json.loads(self.call(path)[1]), plan)
            request.assert_called_once_with("traffic-mode", {}, timeout=15)
            request.reset_mock()
            request.return_value = {"mode":"pausing"}
            code, data = self.call(path, fields)
            self.assertEqual((code, json.loads(data)), (202, request.return_value))
            request.assert_called_once_with("traffic-mode", change, timeout=20)
            request.reset_mock()
            request.side_effect = ValueError(web.traffic_mode.CHANGED)
            self.assertEqual(self.call(path, fields)[0], 409)
            request.side_effect = ConnectionError()
            self.assertEqual(self.call(path)[0], 503)

    def test_traffic_pause_exposes_status_but_locks_network_changes_and_allows_resume(self):
        self.status.return_value.update(traffic_mode={"phase":"direct", "count":2, "cloud_pending":True,
                                                    "secret":"hidden", "expected":"d"*64})
        self.headers["X-CSRF"] = self.login()
        view = json.loads(self.call("/api/status")[1])
        self.assertEqual(view["traffic_mode"], dict(phase="direct", count=2, cloud_pending=True))
        with patch("vless.traffic_mode.paused", return_value=True), patch("vless.profile_control.request") as request:
            for path in ("/api/profiles/priority", "/api/update", "/api/tools/start", "/api/forwarding-guard"):
                self.assertEqual(self.call(path, {})[0], 409)
            data = dict(mode="vpn", expected="c"*64)
            self.assertEqual(self.call("/api/traffic-mode", dict(data, password="x"))[0], 400)
            request.assert_not_called()
            request.return_value = {"mode":"resuming"}
            self.assertEqual(self.call("/api/traffic-mode", data)[0], 202)
            request.assert_called_once_with("traffic-mode", data, timeout=20)
            self.assertEqual(self.call("/api/logout", {})[0], 200)

    def test_forwarding_guard_requires_explicit_consent_admin_password_and_csrf(self):
        path = "/api/forwarding-guard"
        data = dict(profile="primary", current="b" * 64, mode="ipv6", confirm_native=True)
        self.assertEqual(self.call(path, data)[0], 401)
        token = self.login()
        self.assertEqual(self.call(path, data)[0], 403)
        self.headers["X-CSRF"] = token
        with patch("vless.profile_control.request") as request, patch("vless.wan.listing", return_value={"1": {}}):
            self.assertEqual(self.call("/api/profiles/forwarding-guard", data)[0], 400)
            self.assertEqual(self.call(path, data)[0], 403)
            self.assertEqual(self.call(path, dict(data, confirm_native=False))[0], 400)
            self.assertEqual(self.call(path, dict(data, password="wrong"))[0], 403)
            request.assert_not_called()
            self.assertEqual(self.call(path, dict(data, password=self.login_data["password"]))[0], 200)
            request.assert_called_once_with("forwarding-guard", data, timeout=20)

    def test_dns_flush_is_admin_only_bounded_and_independent_of_edits(self):
        from vless import dns_cache
        path = "/api/dns/flush"
        self.assertEqual(self.call(path, {})[0], 401)
        csrf = self.login()
        with patch("vless.profile_control.request", return_value={"signalled": True, "extra": "private"}) as call:
            self.assertEqual(self.call(path, {})[0], 403)
            self.headers["X-CSRF"] = csrf
            for role in ("viewer", "operator"):
                with patch.object(self.panel.auth, "get", return_value={"user": role, "role": role, "csrf": csrf}):
                    self.assertEqual(self.call(path, {})[0], 403)
            self.assertNotEqual(self.call(path)[0], 200)
            self.assertEqual(self.call(path, {"pid": 123})[0], 400)
            with self.panel.updating:
                self.assertEqual(self.call(path, {})[0], 409)
            call.assert_not_called()
            status, body = self.call(path, {})
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body), {"signalled": True})
            call.assert_called_once_with("dns-flush", {}, timeout=6)
            call.return_value = None
            self.assertEqual(self.call(path, {})[0], 503)
            for error, expected in ((ValueError(dns_cache.UNAVAILABLE), 503), (ValueError(dns_cache.WAIT), 429),
                                    (ConnectionError("private"), 503), (ValueError("private"), 503)):
                call.side_effect = error
                status, body = self.call(path, {}, **{"X-UDR-Language": "en"})
                self.assertEqual(status, expected)
                self.assertNotIn("private", json.loads(body)["error"])
                self.assertTrue(json.loads(body)["error"].isascii())

    def test_router_reconnect_requires_preview_code_confirm_and_admin_password(self):
        path = "/api/routing/router-reconnect"
        self.assertEqual(self.call(path)[0], 401)
        self.headers["X-CSRF"] = self.login()
        fields = {"confirm": True, "code": "8" * 24}
        with patch("vless.profile_control.request", return_value={"count": 2}) as action:
            self.assertEqual(json.loads(self.call(path)[1]), {"count": 2})
            action.assert_called_once_with("router-connections", {}, timeout=10)
            action.reset_mock()
            self.assertEqual(self.call(path, fields)[0], 403)
            self.assertEqual(self.call(path, dict(fields, confirm=1))[0], 400)
            self.assertEqual(self.call(path, dict(fields, address="192.0.2.1"))[0], 400)
            self.assertEqual(self.call(path, dict(fields, code="wrong"))[0], 400)
            action.assert_not_called()
            self.assertEqual(self.call(path, dict(fields, password=self.login_data["password"]))[0], 200)
            action.assert_called_once_with("router-reconnect", fields, timeout=30)

    def test_security_unban_requires_admin_password_confirmation_and_one_private_token(self):
        path = "/api/security/unban"
        args = {"id": "a" * 32, "confirm": True}
        password = self.login_data["password"]
        self.assertEqual(self.call(path, args)[0], 401)
        csrf = self.login()
        self.assertEqual(self.call(path, args)[0], 403)
        self.headers["X-CSRF"] = csrf
        with patch("vless.profile_control.request", return_value={"released": 1}) as request:
            self.assertEqual(self.call(path, dict(args, password="wrong"))[0], 403)
            for bad in (dict(args, id="192.0.2.1"), dict(args, ip="192.0.2.1"), dict(args, confirm=False)):
                self.assertEqual(self.call(path, dict(bad, password=password))[0], 400)
            request.assert_not_called()
            self.assertEqual(self.call(path, dict(args, password=password))[0], 200)
            request.assert_called_once_with("security-unban", args, timeout=12)

    def test_wan_editor_requires_review_and_password(self):
        path="/api/security/policy"
        body=dict(action="apply", operation="off", policy=None, expected="a"*64)
        login=dict(password=self.login_data["password"], confirm=True)
        self.assertEqual(self.call(path, body)[0],401)
        token=self.login()
        self.assertEqual(self.call(path, body)[0],403)
        self.headers["X-CSRF"]=token
        with patch("vless.tool_control.request", return_value={"applied":True}) as request:
            self.assertEqual(self.call(path, body)[0],400)
            self.assertEqual(self.call(path, dict(body, **login, extra=True))[0],400)
            self.assertEqual(self.call(path, dict(body, confirm=True, password="wrong"))[0],403)
            request.assert_not_called()
            self.assertEqual(self.call(path, dict(body, **login))[0],200)
            request.assert_called_once_with("wan-policy",body)
            self.assertEqual(self.call("/api/tools/start", {"kind":"wan-policy", **body})[0],400)

    def test_security_is_a_read_only_admin_view(self):
        path = "/api/security"
        self.assertEqual(self.call(path)[0], 401)
        self.headers["X-CSRF"] = self.login()
        with patch("vless.profile_control.request", return_value={"time": 10, "score": None}) as request:
            self.assertEqual(json.loads(self.call(path)[1]), {"time": 10, "score": None})
            self.assertEqual(self.call(path, {"apply": True})[0], 404)
            request.assert_called_once_with("security", {}, timeout=12)
            request.side_effect = ConnectionError("details")
            code, body = self.call(path)
            self.assertEqual(code, 503)
            self.assertNotIn(b"details", body)

    def test_service_maintenance_needs_admin_password_csrf_and_explicit_action(self):
        path = "/api/services/apply"
        body = dict(password=self.login_data["password"], action="repair", expected="a"*64, confirm=True)
        self.assertEqual(self.call(path, body)[0], 401)
        token = self.login()
        self.assertEqual(self.call(path, body)[0], 403)
        self.headers["X-CSRF"] = token
        with patch("vless.profile_control.request", return_value={"action":"repair", "started":104}) as request:
            for bad in (dict(body, confirm=1), dict(body, action="ssh"), dict(body, expected=None), dict(body, unit="ssh")):
                self.assertEqual(self.call(path, bad)[0], 400)
            with self.panel.updating:
                self.assertEqual(self.call(path, body)[0], 409)
            self.assertEqual(self.call(path, dict(body, password="wrong"))[0], 403)
            request.assert_not_called()
            self.assertEqual(self.call(path, body)[0], 202)
            request.assert_called_once_with("services", {"action":"repair", "expected":"a"*64}, timeout=30)
            self.assertEqual(self.call(path, dict(body, action="pause.wan_guard"))[0], 400)
            self.assertEqual(self.call(path, dict(body, action="restart.mqtt"))[0], 202)
            request.assert_called_with("modules", {"action":"restart.mqtt", "expected":"a"*64}, timeout=30)

    def test_extra_authority_same_origin_private_sources_and_lockout_guard(self):
        from vless import web_network as net
        self.headers["X-CSRF"]=self.login()
        current=json.loads(self.call("/api/access")[1])["network"]
        alias="router.home:"+str(self.panel.server_port)
        path="/api/panel/network"
        body=dict(allow=["127.0.0.1/32","100.65.0.0/16"],hosts=["router.home"],
                  expected=current["expected"],password=self.login_data["password"],confirm=True)
        self.assertEqual(self.call("/",Host=alias)[0],421)
        self.assertEqual(self.call(path,dict(body,allow=["10.1.0.0/16"]))[0],400)
        self.assertEqual(self.call(path,dict(body,password="bad"))[0],403)
        self.assertEqual(self.call(path,dict(body,expected="a"*64))[0],409)
        self.assertEqual(self.call(path,body)[0],200)
        self.assertEqual(self.call("/api/status")[0],401)
        self.assertEqual(self.call("/",Host=alias)[0],200)
        self.assertEqual(self.call("/",Host=alias+"1")[0],421)
        self.assertEqual(self.call("/api/login",self.login_data,Host=alias)[0],403)
        self.assertEqual(self.call("/api/login",self.login_data,Host=alias,Origin="https://"+alias)[0],200)
        self.assertFalse(net.allows(net.read(self.dir),"192.168.0.4"))
        self.assertTrue(net.allows(net.read(self.dir),"100.65.0.1"))
        self.assertFalse(net.allows(net.read(self.dir),"100.66.0.1"))

    def test_profile_display_optimistic_changes_and_public_allowlist(self):
        from vless import config
        path="/api/display"
        config.save(self.dir / "config.json", {"main":"vless://private-main","backup":"vless://private-backup"})
        self.assertEqual(self.call(path)[0],401)
        csrf = self.login()
        original=json.loads(self.call(path)[1])
        self.assertNotIn("private",json.dumps(original))
        record=dict(alias="Office",label="Офис",channels={"backup":"Запас"})
        body=dict(profile="primary", changes=record, expected=original["expected"])
        self.assertEqual(self.call(path,body)[0],403)
        self.headers["X-CSRF"]=csrf
        self.assertEqual(self.call(path,dict(body, changes={"main":"vless://bad"}))[0],400)
        self.assertEqual(self.call(path,body)[0],200)
        self.assertEqual(self.call(path,body)[0],409)
        self.assertEqual(json.loads(self.call("/api/status")[1])["display"]["primary"], record)
        self.assertEqual(config.read(self.dir/"config.json")["backup"],"vless://private-backup")

    def test_header_version_comes_from_running_panel_after_login(self):
        self.assertEqual(self.call("/api/status")[0], 401)
        self.login()
        for release in ("1.6.0-rc.123", None):
            with patch("vless.system_info.RUNNING", release):
                self.assertEqual(json.loads(self.call("/api/status")[1])["panel_version"], release)

    def test_drift_is_an_admin_read_only_operation(self):
        path = "/api/drift"
        self.assertEqual(self.call(path)[0], 401)
        self.headers["X-CSRF"] = self.login()
        with patch("vless.profile_control.request", return_value={"ok": True}) as request:
            self.assertEqual(json.loads(self.call(path)[1]), {"ok": True})
            request.assert_called_once_with("drift", {}, timeout=10)
            self.assertEqual(self.call(path, {"repair": True})[0], 404)
        for bind in (None, "", "0.0.0.0", "127.1.2.3", "::1", "example.org", "192.0.2.2", "100.64.1.1"):
            with self.subTest(bind=bind), patch.object(self.panel, "bind", bind):
                code, payload, *_ = self.call("/api/status")
                self.assertEqual(code, 200)
                self.assertNotIn("panel_ipv4", json.loads(payload))
        with patch("vless.profile_control.request", side_effect=ConnectionRefusedError), \
                patch.object(self.panel, "bind", "192.168.10.1"):
            self.assertEqual(self.call(path)[0], 503)
            self.assertEqual(json.loads(self.call("/api/status")[1])["panel_ipv4"], "192.168.10.1")

    def test_https_roles_and_session_revocation(self):
        admin_csrf = self.login()
        admin_cookie = self.cookie
        self.headers["X-CSRF"] = admin_csrf
        pwd = "subscriber-test-01"
        for role in ("viewer", "operator"):
            self.assertEqual(self.call("/api/users/set", dict(name=role, role=role, new_password=pwd,
                             password=self.login_data["password"]))[0], 200)
        for role in ("viewer", "operator"):
            self.assertEqual(self.call("/api/login", dict(user=role, password=pwd))[0], 200)
            self.cookie = self.received["Set-Cookie"].split(";")[0]
            with patch.object(self.panel, "bind", "192.168.10.1"):
                status = json.loads(self.call("/api/status")[1])
            self.assertNotIn("panel_ipv4", status)
            self.assertIsNone(status["main"]["host"])
            self.assertNotIn("routing", status)
            self.assertEqual(status["role"], role)
            self.assertEqual(json.loads(self.call("/api/tools/job")[1]), {"running": False})
            self.headers["X-CSRF"] = status["csrf"]
            self.assertEqual(self.call("/api/traffic-mode")[0], 403)
            self.assertEqual(self.call("/api/traffic-mode", {"mode":"vpn","expected":"a"*64})[0], 403)
            self.assertEqual(self.call("/api/history")[0], 403)
            self.assertEqual(self.call("/api/exporter")[0], 403)
            self.assertEqual(self.call("/api/exporter", {})[0], 403)
            self.assertEqual(self.call("/api/xray")[0], 403)
            self.assertEqual(self.call("/api/backup")[0], 403)
            self.assertEqual(self.call("/api/backup", {"action": "check"})[0], 403)
            self.assertEqual(self.call("/api/drift")[0], 403)
            self.assertEqual(self.call("/api/services/apply", {})[0], 403)
            self.assertEqual(self.call("/api/security/policy", {})[0], 403)
            self.assertEqual(self.call("/api/tools/start", {"kind":"switch-test"})[0], 403)
            self.assertEqual(self.call("/api/security")[0], 403)
            self.assertEqual(self.call("/api/security/unban", {})[0], 403)
            self.assertEqual(self.call("/api/update")[0], 403)
            self.assertEqual(self.call("/api/update/log")[0], 403)
            self.assertEqual(self.call("/api/system")[0], 403)
            self.assertEqual(self.call("/api/profiles/restart-pause", {})[0], 403)
            self.assertEqual(self.call("/api/update", {})[0], 403)
            self.assertEqual(self.call("/api/wan-fallback")[0], 403)
            self.assertEqual(self.call("/api/routing/router-preview")[0], 403)
            self.assertEqual(self.call("/api/routing/router-reconnect")[0], 403)
            self.assertEqual(self.call("/api/routing/router-reconnect", {})[0], 403)
            self.assertEqual(self.call("/api/chain")[0], 403)
            self.assertEqual(self.call("/api/chain", {})[0], 403)
            self.assertEqual(self.call("/api/ipv6")[0], 403)
            self.assertEqual(self.call("/api/ipv6", {})[0], 403)
            self.assertEqual(self.call("/api/wan-fallback", {})[0], 403)
            self.assertEqual(self.call("/api/forwarding-guard", {})[0], 403)
            self.assertEqual(self.call("/api/xray", {})[0], 403)
            self.assertEqual(self.call("/api/events")[0], 403)
            self.assertEqual(self.call("/api/channels/history")[0], 403)
            self.assertEqual(self.call("/api/channels/history/7.csv")[0], 403)
            self.assertEqual(self.call("/api/display")[0], 403)
            self.assertEqual(self.call("/api/panel/network",{})[0],403)
            self.assertNotIn("network",json.loads(self.call("/api/access")[1]))
            self.assertEqual(self.call("/api/clients/active")[0], 403)
            self.assertEqual(self.call("/api/logs")[0], 403)
            self.assertEqual(self.call("/api/support")[0], 403)
            self.assertEqual(self.call("/api/users/remove", {"name": "admin"})[0], 403)
            self.assertEqual(self.call("/api/profiles/swap", {"id": "1", "rail": "wgclt2"})[0], 403)
            self.assertEqual(self.call("/api/profiles/assign", {"id": "1", "role": "main", "target": "backup"})[0], 403)
            fields = {"id": "1", "rail": "wgclt2", "role": "main", "seconds": 300}
            with patch("vless.profile_control.request") as request:
                self.assertEqual(self.call("/api/profiles/priority", fields)[0], 200 if role == "operator" else 403)
                self.assertEqual(request.called, role == "operator")
                request.reset_mock()
                manual = dict(fields, role="backup", seconds=0, until_failure=True)
                self.assertEqual(self.call("/api/profiles/priority", manual)[0], 200 if role == "operator" else 403)
                self.assertEqual(request.called, role == "operator")
        operator_cookie = self.cookie
        self.cookie = admin_cookie
        self.headers["X-CSRF"] = admin_csrf
        view = json.loads(self.call("/api/access")[1])
        session = next(row for row in view["sessions"] if row["user"] == "operator")
        self.assertEqual(self.call("/api/session/revoke", {"id": session["id"]})[0], 200)
        self.cookie = operator_cookie
        self.assertEqual(self.call("/api/status")[0], 401)

    def test_admin_active_clients_only_fixed_read(self):
        path = "/api/clients/active"
        self.assertEqual(self.call(path)[0], 401)
        self.login()
        with patch("vless.profile_control.request", return_value=dict(time=123, groups=[], limited=False)) as request:
            self.assertEqual(json.loads(self.call(path)[1])["devices"], 0)
            request.assert_called_once_with("active-clients", {}, timeout=8)
            request.side_effect = ValueError("private")
            status, data = self.call(path)
            self.assertEqual(status, 503)
            self.assertNotIn(b"private", data)

    def test_admin_support_and_event_fallback(self):
        for endpoint in ("/api/logs", "/api/support"):
            self.assertEqual(self.call(endpoint)[0], 401)
        self.login()
        with patch("vless.profile_control.request", side_effect=OSError("private")) as call:
            code, data = self.call("/api/logs")
            self.assertEqual(code, 200)
            self.assertFalse(json.loads(data)["journal"])
            self.assertIn(b"login", data)
            self.assertNotIn(b"private", data)
            call.assert_called_once_with("journal", {}, timeout=6)
        with patch("vless.support.cached", return_value={"schema":1}) as action:
            self.assertEqual(json.loads(self.call("/api/support")[1]), {"schema":1})
            action.assert_called_once_with("support", self.dir)
            action.side_effect = ValueError("private")
            code, data = self.call("/api/support")
            self.assertEqual(code, 503)
            self.assertNotIn(b"private", data)

    def test_accounting_and_event_view_require_authentication(self):
        for path in ("/api/events", "/api/traffic/7"):
            self.assertEqual(self.call(path)[0], 401)
        csrf = self.login()
        path = "/api/traffic/settings"
        self.assertEqual(self.call(path, {"enabled": True})[0], 403)
        self.headers["X-CSRF"] = csrf
        self.assertEqual(self.call(path, {"enabled": 1})[0], 400)
        self.assertEqual(self.call(path, {"enabled": True})[0], 200)
        code, data = self.call("/api/events")
        self.assertEqual(code, 200)
        self.assertIn(b"traffic.settings", data)
        self.assertNotIn(self.login_data["password"].encode(), data)
        self.assertEqual(self.call(path, {"enabled": False})[0], 200)

    def test_exporter_panel_needs_csrf_password_consent_and_current_revision(self):
        from vless import exporter
        path = "/api/exporter"
        self.assertEqual(self.call(path)[0], 401)
        csrf = self.login()
        state = json.loads(self.call(path)[1])
        self.assertEqual(state["settings"], exporter.DEFAULT)
        settings = dict(bind="192.168.10.1", port=9105, compat=True, allow=["192.168.10.7"])
        fields = dict(expected=state["expected"], settings=settings,
                      confirm="HTTP", password=self.login_data["password"])
        self.assertEqual(self.call(path, fields)[0], 403)
        self.headers["X-CSRF"] = csrf
        self.assertEqual(self.call(path, dict(fields, confirm=""))[0], 400)
        self.assertEqual(self.call(path, dict(fields, password="wrong"))[0], 403)
        self.assertFalse((self.dir / exporter.FILE).exists())
        code, result = self.call(path, fields)
        self.assertEqual(code, 200)
        self.assertNotIn(b"some-test-pass", result)
        self.assertEqual(json.loads(result)["settings"], dict(settings, allow=["192.168.10.7/32"]))
        self.assertEqual(self.call(path, fields)[0], 409)
        fields.update(settings=exporter.DEFAULT, confirm="", expected=json.loads(result)["expected"])
        self.assertEqual(self.call(path, fields)[0], 200)
        self.assertFalse((self.dir / exporter.FILE).exists())

    def test_history_masks_links_rechecks_export_password_and_guards_restore(self):
        path = "/api/history"
        self.assertEqual(self.call(path)[0], 401)
        link = "vless://12345678-1234-1234-1234-123456789abc@192.0.2.15:443?security=tls"
        config.save(self.dir / "config.json", {"rail": "wgclt1", "main": link,
                                                "backup": link.replace(".15:", ".20:")})
        csrf = self.login()
        code, body = self.call(path)
        self.assertEqual(code, 200)
        self.assertNotIn(b"vless://", body)
        version = json.loads(body)["versions"][0]["version"]
        channels = json.loads(body)["channels"]
        self.assertEqual([row["role"] for row in channels], ["main", "backup"])
        self.assertTrue(all(row["version"] == version for row in channels))
        self.assertNotIn(b"12345678-1234", body)
        data = {"profile": "primary", "version": version}
        self.assertEqual(self.call(path + "/export", dict(data, password="no"))[0], 403)
        self.headers["X-CSRF"] = csrf
        self.assertEqual(self.call(path + "/export", dict(data, password="no"))[0], 403)
        code, body = self.call(path + "/export", dict(data, password="some-test-pass"))
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["main"], link)
        self.assertIn("no-store", self.received["Cache-Control"])
        self.assertEqual(self.call(path + "/restore", dict(data, current="stale"))[0], 400)
        self.assertEqual(self.call(path + "/restore", dict(data, current=version))[0], 400)

    def test_explicit_source_import_is_not_granted_by_the_file_or_an_earlier_preview(self):
        from test_versions import MAIN, BACKUP, CFG
        with patch.object(config, "check"):
            config.update(MAIN, BACKUP, route=CFG, directory=self.dir)
        self.headers["X-CSRF"] = self.login()
        request = dict(target="settings", bundle=dict(format="udr-amnezia-settings",
                       settings=dict(RECOVER_SEC="30", LIST_URLS="https://feed.example/secret")))
        base = "/api/transfer/"
        for invalid in (1, "true", None):
            self.assertEqual(self.call(base+"preview", dict(request, include_sources=invalid))[0], 400)
        reply = json.loads(self.call(base+"preview", request)[1])
        self.assertIn("LIST_URLS", reply["imported"]["skipped"])
        fields = dict(request, include_sources=True, password=self.login_data["password"], ticket=reply["ticket"],
                      confirm=True)
        self.assertEqual(self.call(base+"apply", fields)[0], 409)
        code, raw = self.call(base+"preview", dict(request, include_sources=True))
        self.assertEqual(code, 200)
        self.assertNotIn(b"secret", raw)
        reply = json.loads(raw)
        self.assertEqual(reply["imported"]["source_count"], 1)
        self.assertEqual(self.call(base+"apply", dict(fields, ticket=reply["ticket"]))[0], 200)
        self.assertEqual(config.read(self.dir/"config.json")["routing"]["list_urls"], "https://feed.example/secret")

    def test_encrypted_settings_transfer_requires_reauth_and_fresh_review(self):
        from test_versions import MAIN, BACKUP, UUID, CFG
        def declared(path, size):
            # Reject on headers alone. Sending a large body concurrently with
            # the early response can race socket closure on slower systems.
            conn = http.client.HTTPSConnection(self.panel.host, context=self.tls, timeout=5)
            try:
                conn.putrequest("POST", path)
                for key, value in self.headers.items():
                    conn.putheader(key, value)
                if self.cookie:
                    conn.putheader("Cookie", self.cookie)
                conn.putheader("Content-Length", str(size))
                conn.endheaders()
                response = conn.getresponse()
                response.read()
                return response.status
            finally:
                conn.close()

        base = "/api/transfer/"
        export = {"target": "primary", "password": self.login_data["password"]}
        self.assertEqual(self.call(base+"export", export)[0], 401)
        self.assertIn(b"portableFile", self.call("/portable.js")[1])
        self.assertEqual(declared(base+"preview", 600000), 401)
        with patch.object(config, "check"):
            old = config.update(MAIN, BACKUP, route=CFG, directory=self.dir)
            csrf = self.login()
            self.assertEqual(self.call(base+"export", export)[0], 403)
            self.headers["X-CSRF"] = csrf
            for role in ("viewer", "operator"):
                for path in web.transfer.PATHS:
                    self.assertFalse(web.access.permitted(role, True, path))
            self.assertEqual(self.call(base+"export", dict(export, password="wrong"))[0], 403)
            code, raw = self.call(base+"export", export)
            self.assertEqual(code, 200)
            self.assertIn(UUID.encode(), raw)
            self.assertNotIn(self.login_data["password"].encode(), raw)
            self.assertNotIn(b"wgclt", raw)
            self.assertEqual(self.received["Cache-Control"], "no-store")
            bundle = json.loads(raw)
            bundle["channels"][1]["mtu"] = 1312
            request = {"target":"primary", "bundle":bundle}
            self.assertEqual(declared(base+"preview", 600000), 413)
            self.assertEqual(self.call(base+"preview", dict(request, extra="x"*40000))[0], 400)
            self.assertEqual(declared("/api/tuning", 40000), 413)
            code, raw = self.call(base+"preview", request)
            self.assertEqual(code, 200)
            self.assertNotIn(UUID.encode(), raw)
            self.assertEqual(config.read(self.dir / "config.json"), old)
            data = dict(request, ticket=json.loads(raw)["ticket"], confirm=True)
            self.assertEqual(self.call(base+"apply", data)[0], 400)
            self.assertEqual(self.call(base+"apply", dict(data, password="bad"))[0], 403)
            data["password"] = self.login_data["password"]
            self.assertEqual(self.call(base+"apply", data)[0], 200)
            self.assertEqual(self.call(base+"apply", data)[0], 409)
            self.assertEqual(config.read(self.dir / "config.json")["mtu_backup"], 1312)
            sample = dict(format="udr-amnezia-settings", settings=dict(RECOVER_SEC="320", LIST_URLS="private.example"),
                          labels={"awgbackup": "Paris"})
            request = dict(target="settings", bundle=sample)
            code, raw = self.call(base+"preview", request)
            self.assertEqual(code, 200)
            self.assertNotIn(b"private.example", raw)
            self.assertEqual(json.loads(raw)["imported"]["skipped"], ["LIST_URLS"])
            data = dict(request, ticket=json.loads(raw)["ticket"], confirm=True)
            self.assertEqual(self.call(base+"apply", dict(data, password="bad"))[0], 403)
            self.assertEqual(self.call(base+"apply", dict(data, password=export["password"]))[0], 200)
            saved = config.read(self.dir / "config.json")
            self.assertEqual(saved["recover"], 320)
            self.assertEqual(saved["display"]["primary"]["channels"]["backup"], "Paris")
            self.assertEqual(saved["backup"], BACKUP)

    def test_compare_and_assign_saved_node_through_https_and_local_socket(self):
        from functools import partial
        from socketserver import UnixStreamServer
        from test_subscriptions import FEED, RAW, MAIN
        from vless import subscriptions, tool_control as control, vps
        nodes, _ = subscriptions.parse(RAW)
        cfg = dict(rail="wgclt1", mark="0x21640000/0x3ffe0000", table=178, wan="eth3", mtu=1400,
                   main=MAIN, backup="", single=True, ips=["1.1.1.1"])
        config.save(self.dir / "config.json", cfg)
        config.save(self.dir / subscriptions.REGISTRY,
                    {"demo": dict(nodes=nodes, updated=123, url=FEED, path="auto", skipped=0)})
        sock = UnixStreamServer(str(self.dir / control.SOCKET), control._Handler)
        thread = threading.Thread(target=sock.serve_forever, args=(.05,), daemon=True)
        thread.start()
        self.addCleanup(sock.server_close)
        self.addCleanup(sock.shutdown)
        self.panel.network = partial(control.request, runtime=self.dir)
        path = "/api/subscriptions/"
        for route in ("compare", "confirm", "assign", "pair"):
            for role in ("viewer", "operator"):
                self.assertFalse(web.access.permitted(role, True, path + route))
            self.assertEqual(self.call(path + route, {})[0], 401)
        csrf = self.login()
        view = json.loads(self.call(path[:-1])[1])
        self.assertNotIn("test-token", str(view))
        self.assertNotIn("vless://", str(view))
        source = view["sources"]["demo"]
        args = dict(profile="primary", current=view["targets"]["primary"]["current"], revision=source["revision"])
        page = dict(args, country="DE", name="demo", offset=0)
        check = dict(args, node="demo/" + source["nodes"][1]["id"])
        assign = dict(check, role="append", follow=True, password="some-test-pass")
        pair = dict(main="demo/" + source["nodes"][0]["id"], backup=check["node"], profile="primary",
                    current=args["current"], revisions=[source["revision"]] * 2, single=False,
                    follow=True, password="some-test-pass")
        with patch.object(config, "BASE", self.dir), patch.object(config, "check"), \
                patch.object(subscriptions.routelists, "resolve_public", return_value="9.9.9.9"), \
                patch.object(subscriptions, "_connect_ms", return_value=45) as tcp, \
                patch.object(vps, "verify_link", return_value=160) as verify:
            for route, fields in (("compare", page), ("confirm", check), ("assign", assign), ("pair", pair)):
                self.assertEqual(self.call(path + route, fields)[0], 403)
                self.headers["X-CSRF"] = csrf
                for extra in (dict(address="1.1.1.1"), dict(profile="9"), dict(current=None), dict(url=FEED)):
                    self.assertEqual(self.call(path + route, dict(fields, **extra))[0], 400)
                self.headers.pop("X-CSRF")
            self.headers["X-CSRF"] = csrf
            self.assertEqual(self.call(path + "assign", dict(assign, password="bad-pass"))[0], 403)
            tcp.assert_not_called()
            code, body = self.call(path + "compare", page)
            self.assertEqual((code, json.loads(body)["total"]), (200, 1))
            self.assertEqual(json.loads(body)["rows"][0]["node"], check["node"])
            verify.assert_not_called()
            code, body = self.call(path + "confirm", check)
            self.assertEqual((code, json.loads(body)["https_ms"]), (200, 160))
            self.assertNotIn(b"9.9.9.9", body)
            self.assertEqual(config.read(self.dir / "config.json"), cfg)
            code, body = self.call(path + "assign", assign)
            self.assertEqual((code, json.loads(body)["role"]), (200, "backup"))
            for private in (b"vless://", b"12345678-", b"test-token", b"9.9.9.9"):
                self.assertNotIn(private, body)
            self.assertEqual(self.call(path + "assign", assign)[0], 400)
            self.assertEqual(config.read(self.dir / "config.json")["ips"], ["1.1.1.1", "9.9.9.9"])
            self.assertEqual(verify.call_count, 2)
            self.assertEqual(tcp.call_count, 3)
            self.assertEqual(self.call(path + "pair", pair)[0], 400)  # previous profile
            pair["current"] = json.loads(self.call(path[:-1])[1])["targets"]["primary"]["current"]
            self.assertEqual(self.call(path + "pair", dict(pair, password=""))[0], 403)
            with patch.object(subscriptions.routelists, "resolve_public", side_effect=["8.8.8.8", "9.9.9.9"]):
                code, body = self.call(path + "pair", pair)
            self.assertEqual((code, json.loads(body)["https_ms"]), (200, {"main": 160, "backup": 160}))
            self.assertNotIn(b"8.8.8.8", body)
            self.assertEqual(config.read(self.dir / "config.json")["ips"], ["8.8.8.8", "9.9.9.9"])
            self.assertEqual(verify.call_count, 4)
            self.assertFalse(self.panel.updating.locked())

    def test_subscription_check_is_admin_only_with_csrf_and_no_new_server_fields(self):
        path = "/api/subscriptions/check"
        data = {"node": "demo/" + "a" * 24, "profile": "1"}
        with patch.object(web.subscriptions, "measure", return_value={"tcp_ms": 70, "https_ms": 400}) as probe:
            self.assertEqual(self.call(path, data)[0], 401)
            csrf = self.login()
            self.assertEqual(self.call(path, data)[0], 403)
            self.headers["X-CSRF"] = csrf
            for role in ("viewer", "operator"):
                self.assertFalse(web.access.permitted(role, True, path))
            for bad in (dict(data, host="127.0.0.1"), dict(data, profile="9"), dict(data, node=[]),
                        dict(data, url="https://example.com"), {"node": data["node"]}):
                self.assertEqual(self.call(path, bad)[0], 400)
            probe.assert_not_called()
            code, body = self.call(path, data)
            self.assertEqual((code, json.loads(body)), (200, {"tcp_ms": 70, "https_ms": 400}))
            probe.assert_called_once_with(data["node"], "1", self.dir)
            self.configure.assert_not_called()

    def test_subscriptions_require_csrf_and_explicit_apply(self):
        source = {"name": "example", "path": "tunnel", "url": "https://feed.example/?token=private"}
        path = "/api/subscriptions/set"
        with patch.object(web.subscriptions, "set_source") as save, \
                patch.object(web.subscriptions, "list_nodes", return_value={"example": {"nodes": []}}), \
                patch.object(web.subscriptions, "pair", return_value=("private-main", "private-backup")) as pair:
            self.assertEqual(self.call("/api/subscriptions")[0], 401)
            csrf = self.login()
            self.assertEqual(self.call(path, source)[0], 403)
            save.assert_not_called()
            self.headers["X-CSRF"] = csrf
            code, body = self.call(path, source)
            self.assertEqual((code, json.loads(body)), (200, {}))
            self.assertNotIn(b"token=private", body)
            save.assert_called_once_with("example", source["url"], "tunnel", self.dir)
            save.reset_mock()
            for value in (True, 1, None, "curl", [], {}):
                self.assertEqual(self.call(path, dict(source, compat=value))[0], 400)
            save.assert_not_called()
            self.assertEqual(self.call(path, dict(source, compat="v2rayn"))[0], 200)
            save.assert_called_once_with("example", source["url"], "tunnel", self.dir, compat="v2rayn")
            save.reset_mock()
            self.assertEqual(self.call(path, dict(source, refresh_on_failure=1))[0], 400)
            self.assertEqual(self.call(path, dict(source, refresh_on_failure=True))[0], 200)
            save.assert_called_once_with("example", source["url"], "tunnel", self.dir, refresh_on_failure=True)
            self.configure.assert_not_called()
            self.assertEqual(json.loads(self.call("/api/subscriptions")[1]),
                             {"sources": {"example": {"nodes": []}}})
            selected = {"main": "example/1", "backup": "example/2"}
            self.assertEqual(self.call("/api/subscriptions/apply", selected)[0], 200)
            pair.assert_called_once_with("example/1", "example/2", self.dir)
            self.configure.assert_called_once_with("private-main", "private-backup")
            with patch.object(web.subscriptions, "apply") as apply:
                for bad in (dict(selected, follow=1), dict(selected, profile="9")):
                    self.assertEqual(self.call("/api/subscriptions/apply", bad)[0], 400)
                self.assertEqual(self.call("/api/subscriptions/apply", dict(selected, profile="1", follow=True))[0], 200)
                apply.assert_called_once_with("example/1", "example/2", "1", True, self.dir)

    def test_overview_assignment_requires_admin_csrf_and_serialized_profile_change(self):
        path = "/api/profiles/assign"
        fields = dict(id="primary", rail="wgclt1", role="extra2", target="backup", current="b" * 64)
        with patch.object(web.profile_control, "request") as assign:
            self.assertEqual(self.call(path, fields)[0], 401)
            csrf = self.login()
            self.assertEqual(self.call(path, fields)[0], 403)
            self.headers["X-CSRF"] = csrf
            with self.panel.updating:
                self.assertEqual(self.call(path, fields)[0], 409)
            assign.assert_not_called()
            self.assertEqual(self.call(path, fields)[0], 200)
            assign.assert_called_once_with("assign", fields)

    def test_role_swap_requires_csrf_and_serializes_settings_changes(self):
        path = "/api/channels/swap"
        fields = {"rail": "wgclt1", "current": "f" * 64}
        with patch.object(web.profile_control, "request") as swap:
            self.assertEqual(self.call(path, fields)[0], 401)
            csrf = self.login()
            self.assertEqual(self.call(path, fields)[0], 403)
            self.headers["X-CSRF"] = csrf
            for bad in ({}, dict(fields, id="1"), {"unexpected": True}):
                self.assertEqual(self.call(path, bad)[0], 400)
            with self.panel.updating:
                self.assertEqual(self.call(path, fields)[0], 409)
            swap.assert_not_called()
            self.assertEqual(self.call(path, fields)[0], 200)
            swap.assert_called_once_with("swap", dict(fields, id="primary"))
            swap.side_effect = ConnectionError("Контроллер недоступен.")
            self.assertEqual(self.call(path, fields)[0], 503)
            self.assertFalse(self.panel.updating.locked())

    def test_tuning_api_validation_and_lock(self):
        data = {"mtu_main": 1380, "mtu_backup": 1460, "recover": 90, "preferred": "backup",
                "latency_limit_ms": 1000, "loss_limit_pct": 20}
        self.assertEqual(self.call("/api/tuning", data)[0], 401)
        csrf = self.login()
        self.assertEqual(self.call("/api/tuning", data)[0], 403)
        self.headers["X-CSRF"] = csrf
        for bad in ({}, {"mtu_main": True}, {"mtu_backup": 1501}, {"mtu_main": "1400"},
                    {"recover": -1}, {"preferred": "direct"}, {"main": "vless://secret"},
                    {"loss_limit_pct": True}, {"loss_limit_pct": 101}, {"loss_limit_pct": -1},
                    {"latency_limit_ms": 2001}, {"latency_limit_ms": False}):
            self.assertEqual(self.call("/api/tuning", bad)[0], 400)
        self.configure.assert_not_called()
        with self.panel.updating:
            self.assertEqual(self.call("/api/tuning", data)[0], 409)
        self.assertEqual(self.call("/api/tuning", data)[0], 200)
        self.configure.assert_called_once_with(**data)

    def test_tuning_reports_verification_and_rollback(self):
        self.headers["X-CSRF"] = self.login()
        self.panel.tune = Mock(return_value="MTU проверен.")
        code, body = self.call("/api/tuning", {"mtu_backup": 1380})
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["message"], "MTU проверен.")
        self.panel.tune.assert_called_once_with(mtu_backup=1380)
        self.configure.assert_not_called()
        self.panel.tune.side_effect = ValueError("Конфигурация восстановлена.")
        observed = []
        send = web._Handler.send_response
        def start_response(handler, code):
            observed.append(handler.server.updating.locked())
            return send(handler, code)
        with patch.object(web._Handler, "send_response", start_response):
            code, body = self.call("/api/tuning", {"mtu_backup": 1500})
        self.assertEqual(observed, [False])
        self.assertEqual(code, 400)
        self.assertIn("восстановлена", json.loads(body)["error"])
        self.assertFalse(self.panel.updating.locked())

    def test_doh_measurement_is_admin_only_and_never_accepts_custom_targets(self):
        path = "/api/dns/test"
        self.assertEqual(self.call(path, {})[0], 401)
        for role in ("viewer", "operator"):
            self.assertFalse(web.access.permitted(role, True, path))
        self.assertTrue(web.access.permitted("admin", True, path))
        csrf = self.login()
        self.assertEqual(self.call(path, {})[0], 403)
        self.headers["X-CSRF"] = csrf
        response = dict(ok=True, active="vlmain", rounds=[])
        with patch.object(self.panel, "network", return_value=response) as request:
            with self.panel.updating:
                self.assertEqual(self.call(path, {})[0], 409)
            for extra in (dict(domain="custom.com"), dict(interface="eth3"), dict(url="bad"), dict(count=2)):
                self.assertEqual(self.call(path, extra)[0], 400)
            request.assert_not_called()
            code, body = self.call(path, {})
            self.assertEqual((code, json.loads(body)), (200, response))
            request.assert_called_once_with("dns-test", {})
            request.reset_mock()
            target = {"profile": "2", "role": "main"}
            for invalid in ({"profile": "2"}, {"role": "main"}, dict(target, host="custom.com"),
                            dict(target, role="eth0"), dict(target, profile="any")):
                self.assertEqual(self.call(path, invalid)[0], 400)
            request.assert_not_called()
            self.assertEqual(self.call(path, target)[0], 200)
            request.assert_called_once_with("dns-test-channel", target)
            request.side_effect = ValueError("unavailable")
            self.assertEqual(self.call(path, {})[0], 400)
            self.assertFalse(self.panel.updating.locked())

    def test_dns_api_authentication_validation_and_lock(self):
        data = {"router": True, "primary": "1.1.1.1"}
        self.assertEqual(self.call("/api/dns", data)[0], 401)
        csrf = self.login()
        self.assertEqual(self.call("/api/dns", data)[0], 403)
        self.headers["X-CSRF"] = csrf
        self.assertEqual(self.call("/api/dns", data, Origin="null")[0], 403)
        with self.panel.updating:
            self.assertEqual(self.call("/api/dns", data)[0], 409)
        self.assertEqual(self.call("/api/dns", data)[0], 428)
        self.assertEqual(self.call("/api/status")[0], 200)
        self.headers["If-Match"] = self.received["ETag"]
        with patch("vless.web.config.update_dns", return_value=data) as edit:
            code, body = self.call("/api/dns", data)
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(body)["dns"], data)
            edit.assert_called_once_with(data, directory=self.dir, expected=self.headers["If-Match"])
            edit.side_effect = ValueError("Invalid DNS")
            self.assertEqual(self.call("/api/dns", data)[0], 400)
            self.assertFalse(self.panel.updating.locked())

    def test_routing_api_authentication_validation_and_lock(self):
        data = {"mode": "geoip", "countries": "cn"}
        self.assertEqual(self.call("/api/routing", data)[0], 401)
        self.assertEqual(self.call("/api/routing/devices")[0], 401)
        csrf = self.login()
        self.assertEqual(self.call("/api/routing", data)[0], 403)
        self.headers["X-CSRF"] = csrf
        self.assertEqual(self.call("/api/routing", data, Origin="null")[0], 403)
        with self.panel.updating:
            self.assertEqual(self.call("/api/routing", data)[0], 409)
        self.assertEqual(self.call("/api/routing", data)[0], 428)
        self.assertEqual(self.call("/api/status")[0], 200)
        self.headers["If-Match"] = self.received["ETag"]
        with patch("vless.web.config.update_routing", return_value=data) as edit:
            code, body = self.call("/api/routing", data)
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(body)["routing"], data)
            edit.assert_called_once_with(data, directory=self.dir, expected=self.headers["If-Match"])
            edit.side_effect = ValueError("Invalid routing")
            self.assertEqual(self.call("/api/routing", data)[0], 400)
        with patch("vless.web.config.refresh_lists") as update:
            self.assertEqual(self.call("/api/routing/refresh", {})[0], 200)
            update.assert_called_once_with(directory=self.dir)
        with patch("vless.web.routecheck.devices", return_value=[]) as discover:
            self.assertEqual(self.call("/api/routing/devices")[0], 200)
            discover.assert_called_once_with()
        with patch("vless.web.routecheck.request_check", return_value={"rows": []}) as check:
            self.assertEqual(self.call("/api/routing/check", {"domain": "example.com"})[0], 200)
            check.assert_called_once_with(directory=self.dir, domain="example.com")
            self.assertEqual(self.call("/api/routing/check", {"domain":"example.com","exec":"x"})[0], 400)
        with patch("vless.web.routecheck.request_compare", return_value={"tunnel": {}, "wan": {}}) as compare:
            path = "/api/routing/compare"
            for bad in ({"domain":"example.com"}, {"domain":"example.com","direct":1},
                        {"domain":"example.com","direct":True,"ip":"127.0.0.1"}):
                self.assertEqual(self.call(path, bad)[0], 400)
            compare.assert_not_called()
            self.assertEqual(self.call(path, {"domain":"example.com","direct":True})[0], 200)
            compare.assert_called_once_with(directory=self.dir, domain="example.com", direct=True)

    def test_site_to_site_selects_a_verified_profile_or_server_and_keeps_stale_writes_out(self):
        from test_config import MAIN, BACKUP, CFG
        from vless import chain
        self.headers["X-CSRF"] = self.login()
        path = self.dir / "config.json"
        config.save(path, dict(CFG, main=MAIN, backup=BACKUP))
        self.status.side_effect = lambda: config.status(self.dir, self.dir)
        self.assertEqual(self.call("/api/status")[0], 200)
        self.headers["If-Match"] = self.received["ETag"]
        backup = chain.catalog(self.dir)["primary"]["channels"]["backup"]["id"]
        data = {"assignments": [
            dict(kind="vpn", value="10.80.1.0/24@vti64", target="vless:primary:wgclt2:" + backup),
            dict(kind="vpn", value="10.80.2.0/24@wgsts1000", target="channel:primary:wgclt2"),
            dict(kind="vpn", value="10.80.3.4@tlprt0", target="wan")]}
        with patch("shutil.which", return_value="/sbin/ipset"):
            old = path.read_bytes()
            for field in ({"value": "10.80.4.0/24@wgclt2"}, {"target": "vless:primary:wgclt2:" + "0"*32}):
                invalid = dict(data["assignments"][0], **field)
                self.assertEqual(self.call("/api/routing", {"assignments": [invalid]})[0], 400)
                self.assertEqual(path.read_bytes(), old)
            code, response = self.call("/api/routing", data)
            self.assertEqual(code, 200, response)
            saved = json.loads(response)["routing"]
            self.assertEqual(saved["assignments"][:2], data["assignments"][:2])
            self.assertEqual(saved["assignments"][2]["value"], "10.80.3.4/32@tlprt0")
            self.assertEqual(self.call("/api/routing", {})[0], 412)
            self.assertEqual(json.loads(self.call("/api/status")[1])["routing"], saved)
            self.assertEqual(config.read(path)["routing"], saved)

    def test_guided_routing_all_six_types_roundtrip_from_default_and_back(self):
        from test_config import MAIN, BACKUP, CFG
        from vless import routeconfig
        self.headers["X-CSRF"] = self.login()
        path = self.dir / "config.json"
        baseline = dict(CFG, main=MAIN, backup=BACKUP, routing=routeconfig.normalize())
        config.save(path, baseline)
        self.status.side_effect = lambda: config.status(self.dir, self.dir)

        def current():
            code, raw = self.call("/api/status")
            self.assertEqual(code, 200)
            self.headers["If-Match"] = self.received["ETag"]
            return json.loads(raw)

        state = current()
        self.assertEqual(state["routing"], baseline["routing"])
        self.assertEqual(state["routing"]["mode"], "all")
        channels = state["channel_catalog"]["primary"]["channels"]
        rule = dict(
            state["routing"], devices="aa:bb:cc:dd:ee:11 direct",
            direct_subnets="192.0.2.10/32", tunnel_subnets="198.51.100.0/24",
            assignments=[
                dict(kind="domain", value="video.example.org", target="wan"),
                dict(kind="domain", value="news.example.org", target="channel:primary:wgclt2"),
                dict(kind="country", value="de", target="role:primary:wgclt2:backup"),
                dict(kind="list", value="https://example.org/networks.txt", target="wan"),
                dict(kind="vpn", value="10.8.0.0/24@wgsrv1",
                     target="vless:primary:wgclt2:" + channels["main"]["id"])])
        with patch("shutil.which", return_value="/sbin/ipset"):
            code, response = self.call("/api/routing", rule)
            self.assertEqual(code, 200, response)
            self.assertEqual(json.loads(response)["routing"], routeconfig.normalize(rule))
            self.assertEqual(self.call("/api/routing", state["routing"])[0], 412)
            now = current()
            self.assertEqual(now["routing"], routeconfig.normalize(rule))
            self.assertEqual(now["dns"], state["dns"])
            # The revision covers the entire profile including its routing policy.
            catalog = now["channel_catalog"]["primary"]
            self.assertNotEqual(catalog["current"], state["channel_catalog"]["primary"]["current"])
            self.assertEqual(catalog["channels"], channels)
            self.assertEqual(config.read(path), dict(baseline, routing=now["routing"]))
            self.assertEqual(self.call("/api/routing", state["routing"])[0], 200)
            self.assertEqual(config.read(path), baseline)
            self.assertEqual(current()["channel_catalog"], state["channel_catalog"])

    def test_cn_bases_roundtrip(self):
        self.headers["X-CSRF"] = self.login()
        path = self.dir / "config.json"
        from test_config import MAIN, BACKUP, CFG
        config.save(path, dict(CFG, main=MAIN, backup=BACKUP))
        self.status.side_effect = lambda: config.status(self.dir, self.dir)
        for ip, url in [(True, True), (False, True), (True, False)]:
            self.assertEqual(self.call("/api/status")[0], 200)
            self.headers["If-Match"] = self.received["ETag"]
            data = dict(mode="geoip", countries="cn", geoip_cn=ip, geourl_cn=url)
            with patch("shutil.which", return_value="/sbin/ipset"):
                self.assertEqual(self.call("/api/routing", data)[0], 200)
            loaded = json.loads(self.call("/api/status")[1])["routing"]
            self.assertEqual((loaded["geoip_cn"], loaded["geourl_cn"]), (ip,url))
            self.assertEqual(loaded, config.read(path)["routing"])

    def test_policy_etag_ignores_metrics_and_rejects_stale_writes(self):
        self.headers["X-CSRF"] = self.login()
        path = self.dir / "config.json"
        config.save(path, {"rail": "wgclt1"})
        self.status.side_effect = lambda: config.status(self.dir, self.dir)
        self.assertEqual(self.call("/api/status")[0], 200)
        old = self.received["ETag"]
        self.assertRegex(old, r'^"[0-9a-f]{64}"$')
        config.save(path, {"rail": "wgclt1", "recover": 90})
        self.assertEqual(self.call("/api/status")[0], 200)
        self.assertEqual(self.received["ETag"], old)
        self.headers["If-Match"] = old
        self.assertEqual(self.call("/api/dns", {"mode": "dot"})[0], 200)
        before = path.read_bytes()
        for endpoint in ("dns", "routing"):
            self.assertEqual(self.call("/api/" + endpoint, {})[0], 412)
            self.assertEqual(path.read_bytes(), before)
        self.assertEqual(self.call("/api/status")[0], 200)
        self.assertNotEqual(self.received["ETag"], old)
        self.headers["If-Match"] = self.received["ETag"]
        self.assertEqual(self.call("/api/routing", {"countries": "cn"})[0], 200)
        self.assertEqual(config.read(path)["dns"]["mode"], "dot")
        self.assertEqual(config.read(path)["recover"], 90)

    def test_request_limit_is_scoped_to_routing(self):
        self.headers["X-CSRF"] = self.login()
        self.headers["If-Match"] = self.received["ETag"]
        for url, length in (("/api/dns", 32768), ("/api/routing", 131072)):
            with self.subTest(url=url):
                # Exactly at the limit, the full body reaches field validation.
                padding = length - len(json.dumps({"data": ""}))
                self.assertEqual(self.call(url, {"data": "x" * padding})[0], 400)
                # The server rejects the headers before reading oversized data.
                # Wait for that reply instead of racing socket close on upload.
                headers = dict(self.headers, Cookie=self.cookie, Expect="100-continue")
                headers["Content-Length"] = str(length + 1)
                conn = http.client.HTTPSConnection(self.panel.host, context=self.tls, timeout=5)
                try:
                    conn.request("POST", url, headers=headers)
                    response = conn.getresponse()
                    self.assertEqual(response.status, 413)
                    self.assertIn("error", json.loads(response.read()))
                finally:
                    conn.close()

    def test_overview_manual_hold_and_auto_over_tls_and_local_control_socket(self):
        from functools import partial
        from socketserver import UnixStreamServer
        import time
        from vless import profile_control as control
        from test_config import MAIN, BACKUP

        csrf = self.login()
        run = self.dir / "run"
        child = run / "profile-1"
        child.mkdir(parents=True)
        config.save(self.dir / "config.json", dict(rail="wgclt1", main=MAIN, backup=BACKUP))
        config.save(self.dir / profiles.REGISTRY, {"1": dict(enabled=True, rail="wgclt2", table=179,
                                                             mark="0x21680000", main=MAIN, backup=BACKUP)})
        files = (self.dir / "config.json", self.dir / profiles.REGISTRY)
        original = [path.read_bytes() for path in files]
        for folder, path, active, target in ((run, files[0], "vlmain", "vlbackup"),
                                             (child, files[1], "vlr1m", "vlr1b")):
            config.save(folder / "state.json", dict(generation=path.stat().st_mtime_ns, stamp=time.monotonic(),
                                                     active=active, pbr_ok=True, kill_switch=True,
                                                     latency={active: 32, target: 55}))
        self.status.side_effect = lambda: config.status(self.dir, run)
        sock = UnixStreamServer(str(run / control.SOCKET), control._Handler)
        thread = threading.Thread(target=sock.serve_forever, args=(.05,), daemon=True)
        thread.start()
        self.addCleanup(sock.server_close)
        self.addCleanup(sock.shutdown)
        route = "/api/profiles/priority"

        def summary(slot):
            status, body = self.call("/api/status" if slot == "primary" else "/api/tools/job")
            self.assertEqual(status, 200)
            for hidden in (b"secret", b"vless://", b"binding", b"generation"):
                self.assertNotIn(hidden, body)
            view = json.loads(body)
            return view if slot == "primary" else view["targets"][slot]

        with patch.object(config, "BASE", self.dir), patch.object(config, "RUN", run), \
                patch.object(control, "request", partial(control.request, runtime=run)):
            for slot, rail, current, folder in (("primary", "wgclt1", "vlmain", run), ("1", "wgclt2", "main", child)):
                hold = dict(id=slot, rail=rail, role="backup", seconds=0, until_failure=True)
                self.assertEqual(self.call(route, hold, **{"X-CSRF": "invalid"})[0], 403)
                self.headers["X-CSRF"] = csrf
                self.assertEqual(self.call(route, dict(hold, rail="wgclt8"))[0], 400)
                self.assertIsNone(summary(slot)["temporary_priority"])
                self.assertEqual(self.call(route, hold)[0], 200)
                row = summary(slot)
                self.assertEqual(row["active"], current)
                self.assertEqual(row["temporary_priority"], dict(role="backup", until_failure=True,
                                                                 remaining_seconds=None))
                other = "1" if slot == "primary" else "primary"
                self.assertIsNone(summary(other)["temporary_priority"])
                path = folder / "state.json"
                state = config.read(path)
                config.save(path, dict(state, kill_switch=False))
                self.assertEqual(self.call(route, hold)[0], 400)
                self.assertEqual(self.call(route, dict(id=slot, rail=rail, role="auto", seconds=0))[0], 200)
                config.save(path, state)
                self.assertIsNone(summary(slot)["temporary_priority"])
                self.assertEqual([path.read_bytes() for path in files], original)

    def test_overview_exposes_only_enabled_profile_summary(self):
        self.login()
        expected = {"enabled": True, "rail": "wgclt2", "active": "main", "active_ok": True,
                    "temporary_priority": {"role": "extra1", "until_failure": True, "remaining_seconds": None},
                    "roles": ["main", "backup", "extra1"], "latency_ms": {"main": 42, "backup": None, "extra1": 80}}
        expected["quality"] = {"backup": {"source": "starting"}}
        samples = {"private": {"source": "queued"}, "main": {"source": "https"},
                   "backup": {"source": "starting", "private": True}, "extra1": "private"}
        rows = {"1": dict(expected, table=99, quality=samples, main="vless://private"),
                "2": {"enabled": False, "rail": "wgclt3"},
                "3": {"enabled": True, "active_ok": False, "emergency_wan": True}}
        with patch("vless.web.profiles.status", return_value=rows):
            code, body = self.call("/api/tools/job")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["targets"], {"1": expected, "3": rows["3"]})
        self.assertNotIn(b"private", body)

    def test_live_failover_requires_a_recent_preview_same_session_password_and_confirmation(self):
        check = {"profile": "1", "kind": "switch-check"}
        fields = dict(check, kind="switch-test", password=self.login_data["password"],
                      confirmation="0" * 32, confirm=True)
        preview = dict(mode="preview", source="main", target="backup", recover=60, min_dwell=5, cycles=3)
        start = "/api/tools/start"

        def job():
            self.assertTrue(self.panel.updating.acquire(timeout=3))
            self.panel.updating.release()
            code, body = self.call("/api/tools/job")
            self.assertEqual(code, 200)
            self.assertNotIn(b"ticket", body)
            self.assertNotIn(fields["password"].encode(), body)
            return json.loads(body)

        csrf = self.login()
        self.assertEqual(self.call(start, fields)[0], 403)
        self.headers["X-CSRF"] = csrf
        for bad in (dict(check, role="main"), dict(check, profile="9"), dict(fields, confirm=1),
                    dict(fields, ticket="x"), dict(fields, password=None), dict(fields, confirm=False)):
            self.assertEqual(self.call(start, bad)[0], 400)
        self.assertEqual(self.call(start, fields)[0], 409)
        with patch("vless.switch_trial.preview", return_value=dict(preview, ticket="a"*24)) as preflight, \
                patch("vless.switch_trial.run", return_value=dict(preview, mode="switched")) as switch:
            self.assertEqual(self.call(start, check)[0], 202)
            status = job()
            self.assertEqual(status["result"], preview)
            fields["confirmation"] = status["confirmation"]
            preflight.assert_called_once_with("1")
            self.assertEqual(self.call(start, dict(fields, profile="primary"))[0], 409)
            self.assertEqual(self.call(start, dict(fields, password="wrong"))[0], 403)
            self.headers["X-CSRF"] = self.login()
            self.assertNotIn("confirmation", job())
            self.assertEqual(self.call(start, fields)[0], 409)
            self.assertEqual(self.call(start, check)[0], 202)
            fields["confirmation"] = job()["confirmation"]
            self.panel.switch_ready["time"] -= 121
            self.assertNotIn("confirmation", job())
            self.assertEqual(self.call(start, fields)[0], 409)
            switch.assert_not_called()
            self.assertEqual(self.call(start, check)[0], 202)
            fields["confirmation"] = job()["confirmation"]
            self.assertEqual(self.call(start, fields)[0], 202)
            result = job()
            self.assertTrue(result["ok"])
            self.assertEqual(result["result"]["mode"], "switched")
            self.assertNotIn("confirmation", result)
            self.assertEqual(self.call(start, fields)[0], 409)
            self.assertEqual(switch.call_count, 1)
            self.assertEqual(switch.call_args.args[:2], ("1", "a" * 24))

    def test_full_system_check_has_no_custom_or_secret_fields(self):
        data = {"kind": "selftest"}
        self.assertEqual(self.call("/api/tools/start", data)[0], 401)
        self.headers["X-CSRF"] = self.login()
        sample = {"ok":False, "findings":[{"reason":"нет ответа DNS-over-HTTPS через канал"}], "count":1}
        with patch("vless.inspection.panel_report", return_value=sample) as check:
            for bad in (dict(data, role="main"), dict(data, profile="1"), dict(data, command="ip addr")):
                self.assertEqual(self.call("/api/tools/start", bad)[0], 400)
            self.assertEqual(self.call("/api/tools/start", data)[0], 202)
            self.assertTrue(self.panel.updating.acquire(timeout=3))
            self.panel.updating.release()
            self.headers["X-UDR-Language"] = "en"
            code, body = self.call("/api/tools/job")
            self.assertEqual(code, 200)
            result = json.loads(body)
            self.assertFalse(result["ok"])
            self.assertIn("No DNS over HTTPS", result["result"]["findings"][0]["reason"])
            check.assert_called_once_with()

    def test_tools_authorization_and_validation(self):
        data = {"kind": "diagnose", "role": "main"}
        self.assertEqual(self.call("/api/tools/job")[0], 401)
        self.assertEqual(self.call("/api/tools/start", data)[0], 401)
        csrf = self.login()
        self.assertEqual(self.call("/api/tools/start", data)[0], 403)
        self.headers["X-CSRF"] = csrf
        for bad in ({"kind": "mtu", "role": "backup"}, {"kind": "speed", "role": "eth3"},
                    dict(data, streams=True), dict(data, url="https://example.com")):
            self.assertEqual(self.call("/api/tools/start", bad)[0], 400)
        with self.panel.updating:
            self.assertEqual(self.call("/api/tools/start", data)[0], 409)
        path = dict(kind="path-ping", role="wan", profile="primary", target="1.1.1.1", method="auto", count=3, direct=True)
        for bad in (dict(path, direct=False), dict(path, role="main"), dict(path, count=True),
                    dict(path, target="127.0.0.1"), dict(path, interface="eth0")):
            self.assertEqual(self.call("/api/tools/start", bad)[0], 400)
        with patch("vless.path_tools.run", return_value={"ok": True, "results": {}}) as check:
            self.assertEqual(self.call("/api/tools/start", path)[0], 202)
            self.assertTrue(self.panel.updating.acquire(timeout=4))
            self.panel.updating.release()
            self.assertEqual(check.call_args.args[1], {k:v for k,v in path.items() if k != "kind"})
            self.assertTrue(json.loads(self.call("/api/tools/job")[1])["ok"])
        with patch("vless.web.diagnostics.diagnose", return_value={"https_ms": 42, "udp_dns": True, "external_ip": None}):
            self.assertEqual(self.call("/api/tools/start", data)[0], 202)
            self.assertTrue(self.panel.updating.acquire(timeout=3))
            self.panel.updating.release()
            code, body = self.call("/api/tools/job")
            self.assertEqual(code, 200)
            self.assertTrue(json.loads(body)["result"]["udp_dns"])
        self.assertEqual(self.call("/api/tools/start", {"kind": "bulk", "url": "https://example.com"})[0], 400)
        sample = {"ok": False, "http": 200, "received": 2000000, "seconds": 12,
                  "first_byte_seconds": 1.1, "error": "timeout"}
        report = {"ok": False, "bytes": 3145728, "profiles": {"1": {"backup": [sample]}}}
        with patch("vless.tool_control.bulkcheck.run", return_value=report) as run:
            self.assertEqual(self.call("/api/tools/start", {"kind": "bulk"})[0], 202)
            self.assertTrue(self.panel.updating.acquire(timeout=3))
            self.panel.updating.release()
            code, body = self.call("/api/tools/job")
            self.assertEqual(code, 200)
            result = json.loads(body)
            self.assertFalse(result["ok"])
            self.assertEqual(result["result"], report)
            run.assert_called_once_with(mib=3, samples=1, timeout=12)

    def test_translate_compare_is_admin_only_with_two_distinct_named_vless_roles(self):
        start = "/api/tools/start"
        data = {"kind": "translate-compare", "profile": "1", "role": "main", "other": "extra1"}
        self.assertEqual(self.call(start, data)[0], 401)
        token = self.login()
        self.assertEqual(self.call(start, data)[0], 403)
        self.headers["X-CSRF"] = token
        for bad in (dict(data, other="wan"), dict(data, other="main"), dict(data, other="all"),
                    dict(data, url="https://invalid"), dict(data, proxy="local"), dict(data, count=9),
                    dict(data, profile="0"), {"kind": "translate-compare", "profile": "1", "role": "main"}):
            self.assertEqual(self.call(start, bad)[0], 400)
        with patch("vless.probes.compare_translate", return_value={"ok": False, "pairs": 3}) as page:
            self.assertEqual(self.call(start, data)[0], 202)
            self.assertTrue(self.panel.updating.acquire(timeout=3))
            self.panel.updating.release()
            result = json.loads(self.call("/api/tools/job")[1])
            self.assertFalse(result["ok"])
            self.assertEqual(result["result"]["pairs"], 3)
            page.assert_called_once_with("main", "extra1", "1")

    def test_profile_tools_reject_wrong_slot_and_record_actual_role(self):
        self.headers["X-CSRF"] = self.login()

        def run(fields):
            self.assertEqual(self.call("/api/tools/start", fields)[0], 202)
            self.assertTrue(self.panel.updating.acquire(timeout=3))
            self.panel.updating.release()
            code, body = self.call("/api/tools/job")
            self.assertEqual(code, 200)
            result = json.loads(body)
            self.assertEqual((result["profile"], result["role"]), ("1", "extra1"))
            return result

        for kind in ("mtu", "diagnose", "speed", "ping", "translate"):
            fields = {"role": "extra1", "kind": kind, "profile": "1"}
            for invalid in (dict(fields, profile="9"), dict(fields, profile=1),
                            dict(fields, role="wan"), dict(fields, url="https://invalid")):
                self.assertEqual(self.call("/api/tools/start", invalid)[0], 400)
        with patch("vless.probes.translate", return_value={"ok": True}) as page:
            self.assertTrue(run(fields)["ok"])
            page.assert_called_once_with("extra1", "1")
        with patch("vless.probes.ping", return_value={"ok": False}) as probe:
            self.assertFalse(run(dict(fields, kind="ping"))["ok"])
            probe.assert_called_once_with("extra1", "1")
        with patch("vless.web.diagnostics.tune", return_value={"original": 1380}) as tune:
            self.assertTrue(run(dict(fields, kind="mtu", confirm=True))["ok"])
            self.assertEqual(tune.call_args.kwargs, {"profile": "1"})
        sample = {"target_ip": "192.0.2.1", "samples": [{"mbps": 50}], "upload_mbps": 8}
        with patch("vless.web.diagnostics.speed_context", return_value=("private", 1350, 10)) as ctx, \
                patch("vless.web.diagnostics.speed", side_effect=lambda *a: sample.copy()) as speed, \
                patch("vless.web.reports.record_speed") as history:
            first = run(dict(fields, kind="speed", mode="bbr"))
            self.assertTrue(first["ok"])
            self.assertNotIn("private", json.dumps(first))
            self.assertNotIn("comparison", first["result"])
            self.assertEqual(first["result"]["mtu"], 1350)
            speed.assert_called_once_with("extra1", 4, 16, "1")
            self.assertEqual(history.call_args.args[:2], ("1", "extra1"))
            second = run(dict(fields, kind="speed", mode="cubic"))
            self.assertEqual(set(second["result"]["comparison"]), {"bbr", "cubic"})
            ctx.side_effect = [("private", 1350, 10), ("private", 1350, 12)]
            self.assertFalse(run(dict(fields, kind="speed"))["ok"])
            self.assertEqual(history.call_count, 2)

    def test_trace_job_requires_session_csrf_and_fixed_parameters(self):
        data = {"kind": "trace", "profile": "1", "role": "backup"}
        self.assertEqual(self.call("/api/tools/start", data)[0], 401)
        csrf = self.login()
        self.assertEqual(self.call("/api/tools/start", data)[0], 403)
        self.headers["X-CSRF"] = csrf
        for bad in (dict(data, host="127.0.0.1"), dict(data, show_addresses=True),
                    dict(data, profile="9"), dict(data, role="wan")):
            self.assertEqual(self.call("/api/tools/start", bad)[0], 400)
        result = {"profile": "1", "role": "backup", "reached": False, "hops": [{"hop": 1, "rtt_ms": None}]}
        with patch("vless.web.routecheck.request_trace", return_value=result) as trace:
            self.assertEqual(self.call("/api/tools/start", data)[0], 202)
            self.assertTrue(self.panel.updating.acquire(timeout=3))
            self.panel.updating.release()
            code, body = self.call("/api/tools/job")
            self.assertEqual(code, 200)
            job = json.loads(body)
            self.assertFalse(job["ok"])
            self.assertEqual(job["kind"], "trace")
            self.assertEqual(job["result"], result)
            trace.assert_called_once_with("1", "backup", directory=self.dir)

    def test_managed_maintenance_requires_explicit_confirmation(self):
        from vless import fleet
        self.headers["X-CSRF"] = self.login()
        secret = "one-time-ssh"
        fields = {"operation": "rotate", "password": self.login_data["password"],
                  "ssh_password": secret, "id": "vps-test"}
        path = "/api/vps/manage"
        self.assertEqual(self.call(path, fields)[0], 400)
        self.assertEqual(self.call(path, dict(fields, confirm=1))[0], 400)
        self.assertEqual(self.call(path, dict(fields, confirm=True, password="invalid"))[0], 403)
        enter, finish = threading.Event(), threading.Event()

        def run(data, base, progress, *, verify):
            self.assertEqual(verify, self.panel.verify_vps)
            self.assertNotIn("password", data)
            self.assertEqual(data["ssh_password"], secret)
            progress("Проверка")
            enter.set()
            finish.wait(7)
            return {"profiles": 2, "applied": True}

        with patch.object(fleet, "run", side_effect=run):
            self.assertEqual(self.call(path, dict(fields, confirm=True))[0], 202)
            try:
                self.assertTrue(enter.wait(3))
                reply = self.call("/api/vps/job")[1]
                self.assertTrue(json.loads(reply)["maintenance"])
                self.assertNotIn(secret.encode(), reply)
                self.assertEqual(self.call(path, dict(fields, confirm=True))[0], 409)
            finally:
                finish.set()
            self.assertTrue(self.panel.updating.acquire(timeout=3))
            self.panel.updating.release()
            final = self.call("/api/vps/job")[1]
            self.assertTrue(json.loads(final)["ok"])
            self.assertNotIn(secret.encode(), final)

    def test_vps_protection_requires_password_plan_confirmation_and_never_takes_ssh_password(self):
        path = "/api/vps/manage"
        fields = dict(operation="protect", id="vps-" + "0"*12, password=self.login_data["password"],
                      expected="a"*64, confirm=True)
        token = self.login()
        self.assertEqual(self.call(path, fields)[0],403)
        self.headers["X-CSRF"] = token
        received = []
        def secure(data, base, **kwargs):
            received.append(data.copy())
            return {"protection":{"ok":True}}
        with patch("vless.fleet.run", side_effect=secure):
            for bad in (dict(fields, confirm=1), dict(fields, expected=None), dict(fields, expected="z"*64),
                        dict(fields, ssh_password="x")):
                self.assertEqual(self.call(path, bad)[0],400)
            self.assertEqual(self.call(path, dict(fields, password="wrong"))[0],403)
            self.assertFalse(received)
            self.assertEqual(self.call(path, fields)[0],202)
            self.assertTrue(self.panel.updating.acquire(timeout=3))
            self.panel.updating.release()
            status = self.call("/api/vps/job")[1]
            self.assertTrue(json.loads(status)["ok"])
            self.assertNotIn(b"a"*64, status)
            fields.pop("password")
            self.assertEqual(received, [fields])

    def test_vps_key_only_requires_fresh_console_consent_and_no_password_login(self):
        path = "/api/vps/manage"
        self.headers["X-CSRF"] = self.login()
        fields = dict(operation="key-only", id="vps-" + "0"*12, password=self.login_data["password"],
                      expected="a"*64, confirm=True, console=True)
        received = []

        def secure(data, base, **kwargs):
            received.append(data.copy())
            return {"ssh": {"key_only": True}}

        with patch("vless.fleet.run", side_effect=secure):
            for bad in (dict(fields, console=1), dict(fields, console=False), dict(fields, ssh_password="x")):
                self.assertEqual(self.call(path, bad)[0], 400)
            self.assertFalse(received)
            self.assertEqual(self.call(path, fields)[0], 202)
            self.assertTrue(self.panel.updating.acquire(timeout=3))
            self.panel.updating.release()
            status = self.call("/api/vps/job")[1]
            self.assertTrue(json.loads(status)["ok"])
            self.assertNotIn(b"a"*64, status)
            fields.pop("password")
            self.assertEqual(received, [fields])

    def test_managed_vps_admin_only_and_password_required(self):
        from vless import fleet
        path = "/api/vps/manage"
        self.assertEqual(self.call("/api/vps")[0], 401)
        self.headers["X-CSRF"] = self.login()
        self.assertEqual(json.loads(self.call("/api/vps")[1])["servers"], [])
        job = dict(operation="audit", id="vps-synthetic", ssh_password="secret")
        with patch.object(fleet, "run", return_value={"id": job["id"]}) as manage:
            self.assertEqual(self.call(path, job)[0], 403)
            self.assertEqual(self.call(path, dict(job, password="bad"))[0], 403)
            manage.assert_not_called()
            request = dict(job, password=self.login_data["password"])
            code, reply = self.call(path, request)
            self.assertEqual(code, 200)
            self.assertNotIn(b"secret", reply)
            manage.assert_called_once()
            for role in ("viewer", "operator"):
                with patch.object(self.panel.auth, "get", return_value={"role": role, "user": role, "csrf": ""}):
                    self.assertEqual(self.call("/api/vps")[0], 403)
                    self.assertEqual(self.call(path, request)[0], 403)
            manage.assert_called_once()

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

    def test_vps_reserves_before_reauth_and_releases_on_error(self):
        self.headers["X-CSRF"] = self.login()
        for path, data in (("/api/vps/setup", {"main": {}}),
                           ("/api/vps/manage", {"operation": "update"})):
            with self.subTest(path=path):
                attempts = []

                def verify(*args, **kwargs):
                    attempts.append((self.panel.updating.locked(), kwargs.get("check_only")))
                    return 401, ""

                with patch.object(self.panel.auth, "login", side_effect=verify):
                    # Busy at arrival. A second request must not wait on a
                    # password check which could outlive the first operation.
                    with self.panel.updating:
                        self.assertEqual(self.call(path, data)[0], 409)
                    self.assertEqual(attempts, [])
                    self.assertEqual(self.call(path, data)[0], 403)
                    self.assertEqual(attempts, [(True, True)])
                self.assertFalse(self.panel.updating.locked())
                with patch.object(self.panel.auth, "login", side_effect=OSError):
                    self.assertEqual(self.call(path, data)[0], 500)
                self.assertFalse(self.panel.updating.locked())

    def test_vps_lock_and_redacted_job(self):
        self.headers["X-CSRF"] = self.login()
        entered, finish = threading.Event(), threading.Event()
        self.addCleanup(finish.set)

        def delayed(data, directory, progress, *, verify):
            self.assertEqual(verify, self.panel.verify_vps)
            progress("Подключение")
            entered.set()
            # Keep the mock busy through all competing requests. The finally
            # block below and test cleanup both release it on failure.
            finish.wait()
            raise RuntimeError(data["main"]["password"])

        job = {"main": {"password": "secret-test-only"}}
        self.assertEqual(self.call("/api/vps/setup", job)[0], 403)
        job["password"] = self.login_data["password"]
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
