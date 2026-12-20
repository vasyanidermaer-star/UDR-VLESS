"""Backup delivery uses synthetic identities and a local HTTPS receiver only."""
from email import policy
from email.parser import BytesParser
import hashlib
import http.server
import json
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from vless import (backup, backup_check, backup_panel, backup_schedule as schedule, backup_targets as targets,
                   backup_telegram as tg, bot, config, delivery, events, notify)

TOKEN = "1234567:" + "f" * 36
OWNER = "8675309"
SETTINGS = dict(chat=OWNER, token=TOKEN, wan=True, daily=False, weekly=False)


@unittest.skipUnless(shutil.which("openssl"), "requires OpenSSL")
class TelegramBackup(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.base = self.root / "installed"
        self.runtime = self.root / "runtime"
        self.base.mkdir()
        self.runtime.mkdir()
        self.opts = {"base": self.base, "runtime": self.runtime}
        config.save(self.base / "config.json",
                    dict(rail="wgclt1", table=178, mark="0x21640000/0x3ffe0000", wan="eth3"))
        self.cert, self.key = self.certificate("receiver")
        schedule.configure(self.cert, 24, 2, **self.opts)
        notify.configure("telegram", SETTINGS, self.base)

    def certificate(self, name):
        cert, key = self.root / (name + ".crt"), self.root / (name + ".key")
        subprocess.run(["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-x509", "-days", "1", "-subj", "/CN=api.telegram.org",
                        "-addext", "subjectAltName=DNS:api.telegram.org", "-keyout", str(key),
                        "-out", str(cert)], capture_output=True, check=True)
        return cert, key

    def enable(self):
        tg.enable(OWNER, True, base=self.base)

    def test_only_new_copies_explicit_owner_and_same_destination(self):
        old = schedule.run_now(**self.opts)
        self.assertFalse(tg.status(self.base)["enabled"])
        for chat, confirm in [(OWNER, False), (OWNER, 1), ("123", True), ("-" + OWNER, True), (None, True)]:
            with self.assertRaises(ValueError):
                tg.enable(chat, confirm, base=self.base)
        notify.configure("telegram", dict(SETTINGS, chat="-1234567"), self.base)
        self.assertFalse(tg.status(self.base)["ready"])
        with self.assertRaises(ValueError):
            self.enable()
        notify.configure("telegram", SETTINGS, self.base)
        self.enable()
        self.assertFalse(tg.pending_names(self.base, old.parent))
        new = schedule.run_now(**self.opts)
        self.assertEqual(tg.pending_names(self.base, new.parent), {new.name})
        auth = targets.grant(new.parent, targets.CHAT)
        self.enable()
        self.assertEqual(auth, targets.grant(new.parent, targets.CHAT))
        source = (new.parent / targets.CHAT).read_text() + targets.marker(new).read_text()
        self.assertNotIn(TOKEN, source)
        self.assertNotIn(OWNER, source)
        self.assertNotIn(TOKEN.encode(), backup._tar(self.base))
        view = json.dumps(backup_panel.status(self.base, self.runtime))
        for secret in (OWNER, TOKEN, auth["id"], new.name, str(new.parent)):
            self.assertNotIn(secret, view)
        # Replacing even the same bot invalidates the grant and never adopts earlier jobs.
        notify.configure("telegram", SETTINGS, self.base)
        self.assertTrue(tg.status(self.base)["paused"])
        with patch.object(delivery, "telegram_backup") as sender:
            self.assertFalse(tg.sync(**self.opts, background=True))
            self.enable()
            self.assertFalse(tg.sync(**self.opts))
            sender.assert_not_called()
        schedule.run_now(**self.opts)
        self.assertEqual(tg.status(self.base)["pending"], 1)
        cert, _ = self.certificate("another")
        schedule.configure(cert, 24, 2, **self.opts)
        self.assertFalse(tg.status(self.base)["enabled"])
        schedule.configure(self.cert, 24, 2, **self.opts)
        self.assertFalse(tg.status(self.base)["enabled"])

    def test_multi_chat_is_opt_in_bound_to_exact_private_admins_and_each_receipt(self):
        admins = ["77331111", "77332222"]
        reader = "99551111"
        notify.configure("telegram", dict(SETTINGS, recipients=[*admins, reader, "-1234"]), self.base)
        bot.configure("read", reader, self.base, admins=" ".join(admins))
        with self.assertRaises(ValueError):
            tg.enable(OWNER, True, base=self.base, admins=",".join(admins))
        bot.configure("control", reader, self.base, admins=" ".join(admins))
        for bad in (None, [], " ", "-1234", admins[0], reader, OWNER, " ".join(admins * 2), "1 " * 120):
            with self.assertRaises(ValueError):
                tg.enable(OWNER, True, base=self.base, admins=bad)
        self.enable()
        with self.assertRaises(ValueError):
            tg.enable(OWNER, True, base=self.base, admins=" ".join(admins))
        old = schedule.run_now(**self.opts)
        tg.disable(base=self.base)
        fields = dict(action="telegram-on", expected=schedule.revision(schedule.settings(self.base)), chat=OWNER,
                      admins=",".join(reversed(admins)), confirm=True)
        backup_panel.validate(fields)
        backup_panel.apply(fields, self.base, self.runtime)
        self.assertFalse(tg.pending_names(self.base, old.parent))
        new = schedule.run_now(**self.opts)
        attempts = []
        now = int(time.time())

        def send(cfg, path, digest, device):
            self.assertEqual((path, device), (new, "vlmain"))
            attempts.append(cfg["chat"])
            with self.assertRaises(ValueError):
                bot.configure("off", "", self.base)
            if len(attempts) == 2:
                raise delivery.Failure("rate", 120)

        with patch.object(delivery, "paths", return_value=["vlmain"]), \
                patch.object(delivery, "telegram_backup", side_effect=send), patch("time.time", return_value=now):
            self.assertTrue(tg.sync(**self.opts))
            self.assertEqual(tg.status(self.base)["delivered"], 1)
            with self.assertRaisesRegex(ValueError, "Telegram"):
                tg.sync(**self.opts)
            self.assertFalse(tg.sync(**self.opts))
            self.assertEqual(tg.pending_names(self.base, old.parent), {new.name})
            with patch("time.time", return_value=now + 121):
                self.assertTrue(tg.sync(**self.opts))
                self.assertEqual(tg.status(self.base)["sent"], 0)
                self.assertTrue(tg.sync(**self.opts))
                self.assertFalse(tg.sync(**self.opts))
        self.assertEqual(attempts, [OWNER, admins[0], admins[1], admins[0]])
        self.assertEqual(tg.status(self.base)["sent"], 1)
        self.assertEqual(tg.status(self.base)["recipients"], 3)
        for secret in (OWNER, TOKEN, *admins):
            for path in (targets.CHAT, tg.STATE):
                self.assertNotIn(secret, (new.parent / path).read_text())
            self.assertNotIn(secret, str(tg.status(self.base)))
        bot.configure("control", reader, self.base, admins=admins[0])
        self.assertTrue(tg.status(self.base)["paused"])
        self.assertFalse(tg.sync(**self.opts, background=True))
        bot.configure("control", reader, self.base, admins=" ".join(admins))
        self.assertTrue(tg.status(self.base)["paused"])

    def test_pending_keeps_copies_rate_limit_survives_restart_and_owner_is_locked(self):
        self.enable()
        first = schedule.run_now(**self.opts)
        second = schedule.run_now(**self.opts)
        with self.assertRaisesRegex(ValueError, "Telegram"):
            schedule.run_now(**self.opts)
        self.assertTrue(first.exists())
        self.assertTrue(second.exists())
        now = int(time.time())

        def blocked(cfg, archive, digest, device):
            self.assertEqual(device, "vlmain")
            self.assertEqual(archive, first)
            with self.assertRaises(ValueError):
                notify.configure("telegram", dict(SETTINGS, chat="123"), self.base)
            with self.assertRaises(ValueError):
                tg.disable(base=self.base)
            raise delivery.Failure("rate", 300)

        with patch.object(delivery, "paths", return_value=["vlmain", "vlbackup"]) as paths, \
                patch.object(delivery, "telegram_backup", side_effect=blocked) as sender, \
                patch("time.time", return_value=now):
            with self.assertRaisesRegex(ValueError, "Telegram"):
                tg.sync(**self.opts)
            paths.assert_called_once_with(False, self.base, self.runtime)
            self.assertEqual(tg.status(self.base)["retry"], now + 300)
            self.assertTrue(backup_panel.health(self.base, self.runtime)["telegram_error"])
            self.assertFalse(tg.sync(**self.opts))
            self.assertEqual(sender.call_count, 1)
            sender.side_effect = None
            with patch("time.time", return_value=now + 301):
                self.assertTrue(tg.sync(**self.opts))
                self.assertEqual(sender.call_args.args[-1], "vlbackup")
                self.assertTrue(tg.sync(**self.opts))
                self.assertFalse(tg.sync(**self.opts))
            self.assertEqual(sender.call_count, 3)
        self.assertEqual(tg.status(self.base)["sent"], 2)
        for secret in (OWNER, TOKEN):
            self.assertNotIn(secret, (first.parent / tg.STATE).read_text())
        self.assertEqual([x["ok"] for x in events.recent(directory=self.base) if x["operation"] == "backup.telegram"],
                         [True, True, False])
        schedule.run_now(**self.opts)
        self.assertFalse(first.exists())
        tg.disable(base=self.base)
        self.assertFalse(tg.status(self.base)["enabled"])
        self.assertTrue(second.exists())

    def test_corruption_oversize_group_or_chat_mismatch_do_not_send(self):
        self.enable()
        path = schedule.run_now(**self.opts)
        digest = backup_check.expected(path)
        private = {"type": "private", "id": int(OWNER)}
        with patch.object(delivery, "_submit") as http, patch.object(delivery, "telegram") as get:
            with self.assertRaises(delivery.Failure):
                delivery.telegram_backup(SETTINGS, path, digest, "eth3")
            with patch.object(delivery, "DOCUMENT_LIMIT", 4), self.assertRaises(delivery.Failure):
                delivery.telegram_backup(SETTINGS, path, digest, "vlmain")
            with self.assertRaises(delivery.Failure):
                delivery.telegram_backup(SETTINGS, path, "0" * 64, "vlmain")
            get.assert_not_called()
            for chat in ({}, dict(private, type="group"), dict(private, id=1), dict(private, id=OWNER)):
                get.return_value = chat
                with self.assertRaises(delivery.Failure):
                    delivery.telegram_backup(SETTINGS, path, digest, "vlmain")
            http.assert_not_called()
            get.return_value = private
            for reply in ({}, {"ok": True, "result": {"chat": private, "document": {"file_name": "wrong"}}},
                          {"ok": True, "result": {"chat": dict(private, id=1)}}):
                http.return_value = reply
                with self.assertRaises(delivery.Failure):
                    delivery.telegram_backup(SETTINGS, path, digest, "vlmain")
            http.reset_mock()
            path.write_bytes(b"plaintext")
            with patch.object(delivery, "paths", return_value=["vlmain"]), self.assertRaises(ValueError):
                tg.sync(**self.opts)
            http.assert_not_called()
            self.assertEqual(tg.status(self.base)["pending"], 1)

    @unittest.skipUnless(shutil.which("curl"), "requires curl")
    def test_real_curl_encrypted_multipart_with_local_tls_and_no_secrets_in_argv(self):
        self.enable()
        path = schedule.run_now(**self.opts)
        cipher = path.read_bytes()
        digest = hashlib.sha256(cipher).hexdigest()
        filename = "udr-" + digest + ".cms"
        receiver = {"type": "private", "id": int(OWNER)}
        received = []

        class Sink(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                if self.path.endswith("/getChat"):
                    received.append(json.loads(raw))
                    result = receiver
                else:
                    mime = ("Content-Type: " + self.headers["Content-Type"] + "\r\n\r\n").encode()
                    msg = BytesParser(policy=policy.default).parsebytes(mime + raw)
                    form = {p.get_param("name", header="content-disposition"): p for p in msg.iter_parts()}
                    doc = form["document"]
                    received.append((self.path.split("/")[-1], form["chat_id"].get_content(),
                                     form["caption"].get_content(), doc.get_filename(), doc.get_payload(decode=True)))
                    result = {"chat": receiver, "document": {"file_name": filename, "file_size": len(cipher)}}
                response = json.dumps({"ok": True, "result": result}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(response)))
                self.end_headers()
                self.wfile.write(response)

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.cert, self.key)
        listener = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Sink)
        listener.socket = ctx.wrap_socket(listener.socket, server_side=True)
        threading.Thread(target=listener.serve_forever, args=(.05,), daemon=True).start()
        self.addCleanup(listener.server_close)
        self.addCleanup(listener.shutdown)
        run = subprocess.run

        def local(command, **kwargs):
            self.assertEqual(command[0], "curl")
            for secret in (TOKEN, OWNER, str(path), digest):
                self.assertNotIn(secret, " ".join(command))
            self.assertIn("if!vlmain", command)
            command = ["if!lo" if arg == "if!vlmain" else arg for arg in command]
            result = run(command + ["-S", "--connect-to", f"api.telegram.org:443:127.0.0.1:{listener.server_port}",
                                    "--cacert", str(self.cert)], **kwargs)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace").replace(TOKEN, "bot"))
            return result

        with patch.object(delivery, "paths", return_value=["vlmain"]), \
                patch.object(delivery.routelists, "resolve_public", return_value="1.1.1.1"), \
                patch.object(subprocess, "run", side_effect=local):
            try:
                self.assertTrue(tg.sync(**self.opts))
            except ValueError:
                self.fail((tg.status(self.base)["failure"], len(received)))
        self.assertEqual(received, [{"chat_id": OWNER}, ("sendDocument", OWNER, "UDR-VLESS SHA-256 " + digest,
                                                        filename, cipher)])
        self.assertEqual(tg.status(self.base)["pending"], 0)
        from vless import backup_password
        if backup_password.schedule_available():
            schedule.configure_password("owner-only password", 24, 2, **self.opts)
            self.assertFalse(tg.status(self.base)["enabled"])
            self.enable()
            schedule.retime(4, 3, **self.opts)
            self.assertTrue(tg.status(self.base)["enabled"])
            path = schedule.run_now(**self.opts)
            cipher = path.read_bytes()
            digest = hashlib.sha256(cipher).hexdigest()
            filename = "udr-" + digest + ".udrbak"
            received.clear()
            with patch.object(delivery, "paths", return_value=["vlmain"]), \
                    patch.object(delivery.routelists, "resolve_public", return_value="1.1.1.1"), \
                    patch.object(subprocess, "run", side_effect=local):
                self.assertTrue(tg.sync(**self.opts))
            self.assertEqual(received, [{"chat_id": OWNER}, ("sendDocument", OWNER,
                              "UDR-VLESS SHA-256 " + digest, filename, cipher)])
            self.assertNotIn(b"owner-only password", cipher)
            self.assertEqual(tg.status(self.base)["pending"], 0)
