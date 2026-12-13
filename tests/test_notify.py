"""Synthetic targets, fake clocks and a private loopback HTTPS listener only."""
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

from vless import backup, config, delivery, events, notify, reports

TOKEN = "123456789:" + "a" * 36
SETTINGS = dict(telegram=dict(chat="12345678", token=TOKEN),
                ntfy=dict(url="https://notify.example/hidden", token="not-real"),
                webhook=dict(url="https://hook.example/hidden?web=secret", header="X-Secret", value='test-"credential"'))


def fields(kind, **changes):
    return dict(dict(SETTINGS[kind], wan=False, daily=False, weekly=False), **changes)


class NotificationsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_strict_settings_and_no_return_of_addresses_or_credentials(self):
        for kind in notify.KINDS:
            notify.configure(kind, fields(kind), self.root)
        self.assertNotIn(notify.FILE, backup.PORTABLE_STATE)
        self.assertEqual((self.root / notify.FILE).stat().st_mode & 0o777, 0o600)
        self.assertEqual(set(notify.status(self.root)["targets"]), set(notify.KINDS))
        data = json.dumps(notify.status(self.root))
        for value in ("hidden", TOKEN, "12345678", "not-real", "credential", "https://"):
            self.assertNotIn(value, data)
        for key, changed in (("telegram", {"chat": "user"}), ("telegram", {"token": "abc"}),
                             ("ntfy", {"wan": 1}), ("ntfy", {"url": "https://127.0.0.1/"}),
                             ("ntfy", {"token": "header\ninjection"}), ("webhook", {"url": "http://bad.example"}),
                             ("webhook", {"header": "Host"}), ("webhook", {"value": "\r\nHost: test"}),
                             ("webhook", {"url": "https://user@host.example/"})):
            with self.assertRaises(ValueError):
                notify.configure(key, fields(key, **changed), self.root)

    def test_backup_failure_alerts_contain_no_paths_or_credentials(self):
        notify.configure("telegram", fields("telegram"), self.root)
        for action in ("backup.local", "backup.sftp", "backup.integrity"):
            for ok in (True, False):
                self.assertTrue(events.record("monitor", action, ok, directory=self.root))
        jobs = config.read(self.root / notify.QUEUE)["jobs"]
        self.assertEqual(len(jobs), 3)
        self.assertTrue(all(j["event"]["level"] == "warning" for j in jobs))
        for value in (str(self.root), "12345678", TOKEN, "vless://"):
            self.assertNotIn(value, str(jobs))

    def test_no_old_jobs_after_rotation_and_opt_in_mute(self):
        self.assertFalse(notify.enqueue("info", "test", "hello", base=self.root))
        notify.configure("webhook", fields("webhook"), self.root)
        notify.configure("ntfy", fields("ntfy"), self.root)
        notify.mute(3600, self.root)
        self.assertFalse(notify.enqueue("info", "test", "hello", base=self.root))
        self.assertTrue(events.record("monitor", "switch.blocked.unavailable", False, "1", self.root))
        self.assertEqual(notify.status(self.root)["targets"]["ntfy"]["pending"], 1)
        notify.configure("webhook", fields("webhook", url="https://new.example/path"), self.root)
        self.assertEqual(notify.status(self.root)["targets"]["webhook"]["pending"], 0)
        notify.configure("ntfy", None, self.root)
        self.assertFalse(config.read(self.root / notify.QUEUE)["jobs"])
        notify.mute(0, self.root)
        self.assertTrue(notify.enqueue("info", "test", "hello", base=self.root))
        self.assertNotIn("new.example", (self.root / notify.QUEUE).read_text())
        self.assertEqual((self.root / notify.QUEUE).stat().st_mode & 0o777, 0o600)
        notify.configure("webhook", None, self.root)
        self.assertEqual(notify.status(self.root)["targets"], {})

    @patch.object(delivery, "paths", return_value=["vlmain"])
    def test_retry_after_failure_does_not_block_another_target(self, paths):
        now = int(time.time())
        for kind in ("webhook", "ntfy"):
            notify.configure(kind, fields(kind), self.root)
        notify.enqueue("warning", "speed", "warning", base=self.root)
        jobs = []

        def send(kind, cfg, event, devices):
            jobs.append((kind, event["id"]))
            if len(jobs) == 1:
                raise delivery.Failure("rate", 120)

        self.assertTrue(notify.send_one(self.root, self.root, now + 1, deliver=send))
        self.assertTrue(notify.send_one(self.root, self.root, now + 2, deliver=send))
        self.assertFalse(notify.send_one(self.root, self.root, now + 120, deliver=send))
        self.assertTrue(notify.send_one(self.root, self.root, now + 121, deliver=send))
        self.assertEqual([x[0] for x in jobs], ["webhook", "ntfy", "webhook"])
        entries = notify.events.recent(directory=self.root)
        self.assertEqual([(x["operation"], x["ok"]) for x in entries if x["origin"] == "notify"],
                         [("delivery.webhook", True), ("delivery.ntfy", True), ("delivery.webhook", False)])
        self.assertEqual(len(set(x[1] for x in jobs)), 1)
        self.assertEqual(notify.status(self.root)["targets"]["webhook"]["outcome"], "ok")

    def test_limits_expiry_and_priority(self):
        now = int(time.time())
        notify.configure("ntfy", fields("ntfy"), self.root)
        with patch.object(notify, "MAX_JOBS", 2):
            for value in ("critical", "info", "warning"):
                notify.enqueue(value, "test", "warning", base=self.root)
            self.assertEqual(notify.status(self.root)["dropped"], 1)
            jobs = config.read(self.root / notify.QUEUE)["jobs"]
            self.assertEqual([x["event"]["level"] for x in jobs], ["critical", "warning"])
        self.assertFalse(notify.send_one(self.root, self.root, now + notify.MAX_AGE + 30))
        self.assertEqual(notify.status(self.root)["dropped"], 3)
        self.assertEqual(notify.status(self.root)["targets"]["ntfy"]["pending"], 0)

    def test_daily_weekly_once_including_delayed_start(self):
        # 21004 is a Monday since 1970-01-01 was a Thursday.
        monday = (21000 + (4 - 21000) % 7) * reports.DAY
        with patch.object(time, "time", return_value=monday - 1000):
            notify.configure("webhook", fields("webhook", daily=True, weekly=True), self.root)
        notify.scheduled(self.root, self.root, monday + 7 * 3600)
        self.assertFalse(config.read(self.root / notify.QUEUE)["jobs"])
        tuesday = monday + reports.DAY + 9 * 3600
        notify.scheduled(self.root, self.root, tuesday)
        notify.scheduled(self.root, self.root, tuesday + 120)
        self.assertEqual([j["event"]["event"] for j in config.read(self.root / notify.QUEUE)["jobs"]],
                         ["report.daily", "report.weekly"])

    def test_health_never_reports_recovery_from_stale_or_removed_channels(self):
        notify.configure("ntfy", fields("ntfy"), self.root)
        sample = {"up": False, "probe_failure_streak": 2}
        row = dict(enabled=True, ready=True, channels={"extra1": sample})
        report = {"fresh": True, "warnings": []}
        with patch.object(reports, "report", return_value=report), \
                patch.object(notify.integrations, "snapshot", return_value={"profiles": {"1": row}}):
            def tick(expected):
                notify.health(self.root, self.root, 1234567)
                jobs = config.read(self.root / notify.QUEUE)["jobs"]
                self.assertEqual([j["event"]["level"] for j in jobs], expected)
            tick([])
            sample["probe_failure_streak"] = 3
            tick(["warning"])
            row["ready"] = False
            sample.update(up=True, probe_failure_streak=0)
            tick(["warning"])
            sample.update(up=False, probe_failure_streak=1)
            row["ready"] = True
            tick(["warning"])
            sample.update(up=True, probe_failure_streak=0)
            tick(["warning", "ok"])
            sample.update(up=False, probe_failure_streak=4)
            tick(["warning", "ok", "warning"])
            row["enabled"] = False
            tick(["warning", "ok", "warning"])
            row["enabled"] = True
            sample.update(up=True, probe_failure_streak=0)
            tick(["warning", "ok", "warning"])

    def test_health_edges_are_bound_to_recipient_and_confirmed_route(self):
        notify.configure("ntfy", fields("ntfy"), self.root)
        report = {"fresh": True, "warnings": ["vpn_subnets"], "checks": {"vpn_subnets": False}}
        with patch.object(reports, "report", return_value=report):
            now = int(time.time())
            def tick():
                notify.health(self.root, self.root, now)
                return [(j["kind"], j["event"]["level"]) for j in config.read(self.root / notify.QUEUE)["jobs"]]
            notify.mute(600, self.root)
            self.assertEqual(tick(), [])
            notify.mute(0, self.root)
            first = [("ntfy", "warning")]
            self.assertEqual(tick(), first)
            notify.configure("webhook", fields("webhook"), self.root)
            both = first + [("webhook", "warning")]
            self.assertEqual(tick(), both)
            self.assertEqual(tick(), both)
            report.update(warnings=[], checks={"vpn_subnets": None})
            self.assertEqual(tick(), both)
            notify.configure("ntfy", fields("ntfy", url="https://notify.example/new"), self.root)
            report.update(checks={"vpn_subnets": True})
            self.assertEqual(tick(), [("webhook", "warning"), ("webhook", "ok")])

    def test_stale_report_holds_old_alarm_but_not_current_channel_checks(self):
        notify.configure("ntfy", fields("ntfy"), self.root)
        report = {"fresh": True, "warnings": ["temperature_c"], "last_sample": 1234000}
        row = dict(enabled=True, ready=True, channels={"main": {"up": True}})
        with patch.object(reports, "report", return_value=report), \
                patch.object(notify.integrations, "snapshot", return_value={"profiles": {"primary": row}}):
            notify.health(self.root, self.root, 1234000)
            report.update(fresh=False, warnings=["stale"])
            row["channels"]["main"] = {"up": False, "probe_failure_streak": 3}
            notify.health(self.root, self.root, 1234200)
            notify.health(self.root, self.root, 1234300)
            levels = lambda: [j["event"]["level"] for j in config.read(self.root / notify.QUEUE)["jobs"]]
            self.assertEqual(levels(), ["warning", "warning", "warning"])
            row["channels"]["main"]["up"] = True
            notify.health(self.root, self.root, 1234350)
            self.assertEqual(levels(), ["warning", "warning", "warning", "ok"])
            report.update(fresh=True, warnings=[])
            notify.health(self.root, self.root, 1234400)
            self.assertEqual(levels(), ["warning"] * 3 + ["ok"] * 3)

    def test_health_shared_legacy_alerts_ignore_unknown_values(self):
        notify.configure("ntfy", fields("ntfy"), self.root)
        state = config.read(self.root / notify.QUEUE)
        state["alerts"] = ["temperature_c", "channel.untrusted-value"]
        config.save(self.root / notify.QUEUE, state)
        report = {"fresh": True, "host": {"temperature_c": None}, "warnings": []}
        with patch.object(reports, "report", return_value=report):
            notify.health(self.root, self.root, 1234567)
            self.assertFalse(config.read(self.root / notify.QUEUE)["jobs"])
            report["host"]["temperature_c"] = 30
            notify.health(self.root, self.root, 1234667)
            jobs = config.read(self.root / notify.QUEUE)["jobs"]
            self.assertEqual([j["event"]["level"] for j in jobs], ["ok"])
            self.assertNotIn("untrusted", str(jobs))

    def test_alert_edges_and_recovery(self):
        notify.configure("ntfy", fields("ntfy"), self.root)
        with patch.object(reports, "report", return_value={"fresh": True, "warnings": ["temperature_c"]}) as health:
            notify.health(self.root, self.root, 1234567)
            notify.health(self.root, self.root, 1234568)
            health.return_value["warnings"] = []
            notify.health(self.root, self.root, 1234569)
        jobs = config.read(self.root / notify.QUEUE)["jobs"]
        self.assertEqual([j["event"]["level"] for j in jobs], ["warning", "ok"])

    def test_paths_include_only_live_tunnels_unless_wan_enabled(self):
        config.save(self.root / "config.json", {"wan": "eth3"})
        sample = dict(enabled=True, ready=True, active="backup",
                      channels={"main": {"up": True}, "backup": {"up": True}})
        with patch.object(delivery.integrations, "snapshot", return_value={"profiles": {"primary": sample}}):
            self.assertEqual(delivery.paths(False, self.root, self.root), ["vlbackup", "vlmain"])
            sample["ready"] = False
            self.assertEqual(delivery.paths(False, self.root, self.root), [])
            self.assertEqual(delivery.paths(True, self.root, self.root), ["eth3"])
        with self.assertRaises(delivery.Failure):
            delivery.send("ntfy", fields("ntfy"), {"id": "test", "level": "ok", "text": "test"}, [])

    @patch.object(delivery.routelists, "resolve_public", return_value="1.1.1.1")
    def test_telegram_rate_limit_and_ntfy_priority(self, resolve):
        data = dict(id="fixture", level="critical", text="alert")
        with patch.object(subprocess, "run") as call:
            call.return_value = subprocess.CompletedProcess([], 0, stdout=b'{"parameters":{"retry_after":90}}\n429')
            with self.assertRaises(delivery.Failure) as failure:
                delivery.send("telegram", fields("telegram"), data, ["vlmain"])
            self.assertEqual(failure.exception.retry, 90)
            self.assertNotIn(TOKEN, str(call.call_args.args[0]))
            self.assertIn(TOKEN.encode(), call.call_args.kwargs["input"])
            call.return_value = subprocess.CompletedProcess([], 0, stdout=b"ok\n200")
            delivery.send("ntfy", fields("ntfy"), data, ["vlmain"])
            self.assertIn(b"Priority: 5", call.call_args.kwargs["input"])
            self.assertIn(b"Authorization: Bearer not-real", call.call_args.kwargs["input"])
            call.return_value = subprocess.CompletedProcess([], 0, stdout=b"\n302")
            with self.assertRaises(delivery.Failure):
                delivery.send("ntfy", fields("ntfy"), data, ["vlmain"])

    @unittest.skipUnless(shutil.which("openssl") and shutil.which("curl"), "requires curl and OpenSSL")
    def test_real_https_post_only_to_loopback(self):
        from http.server import BaseHTTPRequestHandler
        received = []
        class Sink(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                received.append((self.path, self.headers["X-Secret"], self.headers["Idempotency-Key"],
                                 json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
                self.send_response(204)
                self.end_headers()

        subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
                        "-subj", "/CN=hook.example", "-addext", "subjectAltName=DNS:hook.example",
                        "-keyout", "key", "-out", "crt"], cwd=self.root, capture_output=True, check=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.root / "crt", self.root / "key")
        listener = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Sink)
        listener.socket = ctx.wrap_socket(listener.socket, server_side=True)
        threading.Thread(target=listener.serve_forever, args=(.05,), daemon=True).start()
        self.addCleanup(listener.server_close)
        self.addCleanup(listener.shutdown)
        run = subprocess.run

        def local(command, **kwargs):
            self.assertNotIn("secret", " ".join(command))
            self.assertIn("if!lo", command)
            return run(command + ["--connect-to", f"hook.example:443:127.0.0.1:{listener.server_port}",
                                  "--cacert", str(self.root / "crt")], **kwargs)

        with patch.object(delivery.routelists, "resolve_public", return_value="1.1.1.1"), \
                patch.object(subprocess, "run", side_effect=local):
            event = dict(id="fixture", level="info", text='две строки\n"вторая"')
            delivery.send("webhook", fields("webhook"), event, ["lo"])
        self.assertEqual(received, [("/hidden?web=secret", 'test-"credential"', "fixture", event)])
