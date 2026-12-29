import base64
import http.client
import json
import secrets
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from vless import access, config, connections, web


class IPv4(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.lan = "127.0.0.1"
        self.wan = "127.0.0.2"
        self.key = secrets.token_urlsafe(24)
        web.set_password(self.base, self.key)
        self.alt = self.base / "web-ipv4"
        self.alt.mkdir(mode=0o700)
        self.roots = {}
        for folder, address in [(self.base, self.lan), (self.alt, self.wan)]:
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-nodes",
                    "-newkey",
                    "rsa:2048",
                    "-days",
                    "1",
                    "-subj",
                    "/CN=UDR-test",
                    "-addext",
                    "subjectAltName=IP:" + address,
                    "-keyout",
                    "web.key",
                    "-out",
                    "web.crt",
                ],
                capture_output=True,
                check=True,
                cwd=folder,
            )
            self.roots[address] = ssl.create_default_context(cafile=str(folder / "web.crt"))
        with socket.socket() as test:
            test.bind(("0.0.0.0", 0))
            self.port = test.getsockname()[1]
        self.opt = dict(listen="0.0.0.0", bind=self.lan, port=self.port)
        self.file = self.alt / "listen.json"

    def panel(self):
        return web._Panel(self.lan, self.port, self.base, lambda: {}, lambda: None)

    def call(self, address, path="/", body=None, cookie=None, **extra):
        conn = http.client.HTTPSConnection(address, self.port, context=self.roots[address], timeout=6)
        headers = {"Content-Type": "application/json", "Origin": f"https://{address}:{self.port}"}
        if cookie:
            headers["Cookie"] = cookie
        try:
            conn.request(
                "GET" if body is None else "POST",
                path,
                None if body is None else json.dumps(body),
                {**headers, **extra},
            )
            r = conn.getresponse()
            return r.status, r.read(), r.getheader("Set-Cookie", "").split(";")[0]
        finally:
            conn.close()

    def test_require_exact_explicit_opt_in_and_tls(self):
        for opt in (
            None,
            {},
            dict(self.opt, bind=self.wan),
            dict(self.opt, port=1),
            dict(self.opt, extra=1),
            dict(self.opt, listen="::"),
        ):
            if opt is not None:
                config.save(self.file, opt)
            with self.panel() as server:
                self.assertEqual(server.server_address, (self.lan, self.port))
        config.save(self.file, self.opt)
        (self.alt / "web.key").unlink()
        with self.panel() as server:
            self.assertEqual(server.server_address, (self.lan, self.port))

    def test_tls_and_auth_for_both_addresses(self):
        config.save(self.file, self.opt)
        with self.panel() as server:
            self.assertEqual(server.server_address, ("0.0.0.0", self.port))
            self.assertEqual(server.host, f"{self.lan}:{self.port}")
            self.assertFalse(server.verify_request(None, ("203.0.113.1", 40000)))
            th = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
            th.start()
            try:
                for dst in (self.lan, self.wan):
                    self.assertEqual(self.call(dst)[0], 200)
                    self.assertEqual(self.call(dst, Host=f"0.0.0.0:{self.port}")[0], 421)
                    self.assertEqual(self.call(dst, Host=f"untrusted.test:{self.port}")[0], 421)
                    self.assertEqual(self.call(dst, "/api/status")[0], 401)
                    password = dict(user="admin", password=self.key)
                    self.assertEqual(self.call(dst, "/api/login", password, Origin="https://other.invalid")[0], 403)
                    rc, _, cookie = self.call(dst, "/api/login", password)
                    self.assertEqual(rc, 200)
                    rc, payload, _ = self.call(dst, "/api/status", cookie=cookie)
                    self.assertEqual(rc, 200)
                    self.assertEqual(self.call(dst, "/api/logout", {}, cookie)[0], 403)
                    self.assertEqual(
                        self.call(dst, "/api/logout", {}, cookie, **{"X-CSRF": json.loads(payload)["csrf"]})[0], 200
                    )
                    self.assertEqual(self.call(dst, "/api/status", cookie=cookie)[0], 401)
                self.assertEqual(self.call(self.wan, Host=server.host)[0], 421)
            finally:
                server.shutdown()
                th.join(3)

    def test_connections_panel_secure_import_and_network_review(self):
        config.save(self.file, self.opt)
        self.assertFalse(access.permitted("operator", False, "/api/connections"))
        for role in ("viewer", "operator"):
            self.assertFalse(access.permitted(role, False, "/api/tunnels"))
            for path in ("preview", "apply", "plan", "probe", "confirm", "remove", "cancel", "revert", "rename", "save"):
                self.assertFalse(access.permitted(role, True, "/api/tunnels/" + path))
            for path in ("preview", "apply", "plan", "change", "confirm", "check", "cancel", "revert"):
                self.assertFalse(access.permitted(role, True, "/api/connections/" + path))
        dst = self.lan
        url = "/api/connections"
        with self.panel() as server:
            th = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
            th.start()
            try:
                self.assertEqual(self.call(dst, "/connections.js")[0], 200)
                self.assertEqual(self.call(dst, url)[0], 401)
                self.assertEqual(self.call(self.wan, url + "/preview", {})[0], 401)
                code, _, cookie = self.call(dst, "/api/login", dict(user="admin", password=self.key))
                self.assertEqual(code, 200)
                csrf = {"X-CSRF": json.loads(self.call(dst, "/api/status", cookie=cookie)[1])["csrf"]}
                secret = secrets.token_hex(24)
                data = ("hy2://" + secret + "@test.example.net:443#lab").encode()
                files = {"files": [{"name": "lab.txt", "data": base64.b64encode(data).decode()}]}
                self.assertEqual(self.call(dst, url + "/preview", files, cookie)[0], 403)
                self.assertFalse((self.base / connections.DRAFT).exists())

                def check(op="", body=None, expected=200):
                    code, response, _ = self.call(dst, url + op, body, cookie, **csrf)
                    self.assertNotIn(secret.encode(), response)
                    self.assertNotIn(self.key.encode(), response)
                    self.assertEqual(code, expected, json.loads(response).get("error"))
                    return json.loads(response)

                draft = check("/preview", files)
                self.assertEqual(draft["added"], 1)
                check("/apply", dict(token=draft["token"]))
                state = check()
                self.assertEqual(len(state["items"]), 1)
                self.assertFalse(any(g["enabled"] for g in state["groups"]))
                plan = dict(
                    group=state["items"][0]["group"],
                    rev=state["rev"],
                    undo=False,
                    updates=dict(title="Testing local changes"),
                )
                signed = check("/plan", plan)
                change = dict(plan, stamp=signed["stamp"], review=signed["review"], ack=True)
                check("/change", dict(change, password="invalid"), 403)
                check("/change", dict(change, password=self.key, updates={"title": "modified"}), 409)
                self.assertEqual(check()["rev"], state["rev"])
                self.assertIsNone(check("/change", dict(change, password=self.key))["trial"])
                self.assertIn("Testing local changes", [g["title"] for g in check()["groups"]])
                check("/change", dict(change, password=self.key), 409)
                url = "/api/tunnels"
                self.assertEqual(self.call(dst, "/tunnels.js")[0], 200)
                self.assertEqual(self.call(dst, "/routes.js")[0], 200)
                self.assertEqual(self.call(dst, url)[0], 401)
                self.assertEqual(len(check()["items"]), 1)
                extra = dict(kind="hysteria2", label="Lab 2", files=[{
                    "name": "new.txt", "data": base64.b64encode(data.replace(b":443", b":444")).decode()}])
                self.assertEqual(self.call(dst, url + "/preview", extra, cookie)[0], 403)
                draft = check("/preview", extra)
                self.assertEqual(check("/save", dict(token=draft["token"]))["added"], 1)
                state = check()
                self.assertEqual(len(state["items"]), 2)
                uid = next(i["id"] for i in state["items"] if i["name"] == "Lab 2")
                check("/rename", dict(id=uid, rev=state["rev"], label="Renamed"))
                self.assertIn("Renamed", [r["name"] for r in check()["items"]])
                check("/remove", dict(id=uid, rev=check()["rev"], password=self.key))
                self.assertEqual(len(check()["items"]), 1)
            finally:
                server.shutdown()
                th.join(3)
