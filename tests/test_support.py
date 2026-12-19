"""Confidentiality, role boundaries and bounded output of the support and event views."""
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import ctl
from vless import chain, events, profile_control, support

NOW = 1_800_000_000
SECRET = "never-share.test"


class Diagnostics(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        clock = patch("vless.support.time.time", return_value=NOW)
        clock.start()
        self.addCleanup(clock.stop)
        support._cache.clear()
        self.addCleanup(support._cache.clear)

    def test_journal_reconstructs_known_metadata_without_messages(self):
        raw = dict(__REALTIME_TIMESTAMP=str((NOW - 20) * 10**6), PRIORITY="6",
                   _SYSTEMD_UNIT="init.scope", UNIT="udr-vless-web.service",
                   MESSAGE=SECRET, _CMDLINE=SECRET, _HOSTNAME=SECRET,
                   MESSAGE_ID="39f53479d3a045ac8e11786248231fbf")
        items = [raw, dict(raw, PRIORITY="4", MESSAGE_ID=[SECRET], _SYSTEMD_UNIT="udr-vless.service"),
                 dict(raw, PRIORITY="3", MESSAGE_ID=SECRET),
                 dict(raw, MESSAGE_ID="be02cf6855d2428ba40df7e9d022f03d"),
                 dict(raw, _SYSTEMD_UNIT=SECRET), dict(raw, PRIORITY="9"), dict(raw, UNIT=[SECRET]),
                 dict(raw, __REALTIME_TIMESTAMP=str((NOW + 1) * 10**6)),
                 dict(raw, __REALTIME_TIMESTAMP=str((NOW - 86401) * 10**6))]
        payload = b"bad\n\xff\n" + b"\n".join(json.dumps(item).encode() for item in items)
        with patch("vless.support.subprocess.check_output", return_value=payload) as call:
            view = support.journal()
        self.assertTrue(view["partial"] and view["available"])
        self.assertNotIn(SECRET, json.dumps(view))
        self.assertEqual([(r["level"], r["operation"], r["origin"]) for r in view["events"]], [
            ("error", "systemd.failed", "web"), ("error", "systemd.entry", "web"),
            ("warning", "systemd.entry", "controller"), ("info", "systemd.started", "web")])
        args = call.call_args[0][0]
        self.assertEqual(args[0], "journalctl")
        self.assertEqual([args[i+1] for i, val in enumerate(args) if val == "-u"], list(support.UNITS))
        self.assertIn("--output-fields=PRIORITY,_SYSTEMD_UNIT,UNIT,MESSAGE_ID", args)
        self.assertEqual(call.call_args.kwargs["stderr"], subprocess.DEVNULL)
        self.assertLessEqual(call.call_args.kwargs["timeout"], 5)

    def test_missing_journal_and_cache_expiry(self):
        with patch("vless.support.subprocess.check_output", side_effect=[FileNotFoundError(), b"",
                   subprocess.TimeoutExpired("journalctl", 4)]) as call, \
                patch("vless.support.time.monotonic", return_value=10) as clock:
            self.assertFalse(support.cached("journal", self.root)["available"])
            clock.return_value = 24
            self.assertFalse(support.cached("journal", self.root)["available"])
            clock.return_value = 25
            self.assertTrue(support.cached("journal", self.root)["available"])
            self.assertFalse(support.cached("journal", self.root / "other")["available"])
            self.assertEqual(call.call_count, 3)
        profile_control.validate("journal", {})
        with self.assertRaises(ValueError):
            profile_control.validate("journal", {"unit": "other"})
        with self.assertRaises(ValueError):
            support.cached("logs", self.root)

    def test_filters_time_bounds_legacy_redaction_and_counts(self):
        self.assertTrue(events.record("cli", SECRET, True, directory=self.root))
        self.assertTrue(events.record("monitor", "switch.extra6.loss", False, "1", self.root))
        self.assertTrue(events.record("panel", "channels.swap", True, "primary", self.root))
        self.assertTrue(events.record("notify", "delivery.ntfy", False, directory=self.root))
        system = dict(available=True, events=[dict(time=NOW - 3601, profile=None, level="warning",
                                                  origin="core", operation="systemd.entry")])
        result = support.feed(self.root, system)
        self.assertEqual(len(result["events"]), 5)
        self.assertNotIn(SECRET, json.dumps(result))
        self.assertEqual(result["events"][-2]["operation"], "other")
        self.assertEqual(support.select(result, hours=1)["counts"], dict(error=2, ok=2, info=0, warning=0))
        self.assertEqual(support.select(result, hours=24, level="warning")["events"], system["events"])
        view = support.select(result, source="monitor", profile="1", level="error")
        self.assertEqual(view["sampled"], 5)
        self.assertEqual([x["operation"] for x in view["events"]], ["switch.extra6.loss"])
        for fields in ({"level":"odd"}, {"source":"sshd"}, {"hours":2}, {"profile":"other"}):
            with self.assertRaises(ValueError):
                support.select(result, **fields)

    def test_grouped_logs_and_text_use_the_redacted_rows(self):
        events.record("cli", SECRET, True, directory=self.root)
        events.record("cli", "setup", True, directory=self.root)
        events.record("installer", "update", False, directory=self.root)
        events.record("monitor", "switch.main.manual", True, "primary", self.root)
        journal = dict(available=True, events=[dict(time=NOW, profile=None, level="warning",
                                                    origin="web", operation="systemd.entry")])
        view = support.feed(self.root, journal)
        for kind, code in zip(events.KINDS, ("systemd.entry", "setup", "update", "other", "switch.main.manual")):
            data = support.select(view, kind=kind)
            self.assertEqual([r["operation"] for r in data["events"]], [code])
        with patch.object(ctl, "BASE", self.root), patch.object(support, "journal", return_value=journal), \
                patch("sys.stdout", new_callable=io.StringIO) as out:
            ctl.dispatch(ctl.argument_parser().parse_args(["events", "--text", "--kind", "update"]))
            self.assertIn("Z\terror\tinstaller\t-\tupdate\n", out.getvalue())
        self.assertNotIn(SECRET, support.log_text(view["events"]))

    def test_cli_preserves_plain_events_and_filters_before_limit(self):
        events.record("notify", "delivery.telegram", False, directory=self.root)
        events.record("notify", "delivery.webhook", False, directory=self.root)
        events.record("bot", "poll", True, directory=self.root)
        with patch.object(ctl, "BASE", self.root), patch.object(support, "journal",
                   return_value=dict(available=False, events=[])) as query:
            def read(*args):
                with patch("sys.stdout", new_callable=io.StringIO) as out:
                    ctl.dispatch(ctl.argument_parser().parse_args(["events", *args]))
                return json.loads(out.getvalue())

            self.assertEqual(read("--limit", "1")[0]["operation"], "poll")
            query.assert_not_called()
            view = read("--system", "--level", "error", "--source", "notify", "--limit", "1")
            self.assertTrue(view["limited"])
            self.assertFalse(view["journal"])
            self.assertEqual(view["counts"]["error"], 2)
            self.assertEqual([r["operation"] for r in view["events"]], ["delivery.webhook"])

    def test_reports_never_echo_unknown_fields_or_stale_metrics(self):
        row = dict(checks={"route":True, SECRET:False}, enabled=True,
                   channels={"backup":{"process":False, "tun":SECRET, "owner":True, SECRET:True}, SECRET:{}})
        raw = dict(version="1.6.0-rc.59", xray=SECRET, checks={"history":False, "space":True},
                   profiles={"primary":row, SECRET:row}, ok=True, history_lines=1234567)
        data = dict(enabled=True, active="backup", ready=True, kill_switch=True, ipv6_active=SECRET,
                    channels={"backup":{"latency_seconds":.255, "probe_loss_ratio":.05, "host":SECRET},
                              "main":{"latency_seconds":1e300, "probe_loss_ratio":True}, SECRET:{}})
        views = {"primary":data, "1":dict(data, ready=False, active=[SECRET]), SECRET:data}
        events.record("cli", SECRET, True, directory=self.root)
        with patch.object(support.host_audit, "inspect", return_value=raw), \
                patch.object(support.metrics, "snapshot", return_value=dict(profiles=views)) as metrics, \
                patch.object(support, "journal", return_value=dict(available=False, events=[])):
            result = support.report(self.root, self.root)
            metrics.side_effect = ValueError(SECRET)
            self.assertIsNone(support.report(self.root, self.root)["profiles"])
        for hidden in (SECRET, "history", "1234567", str(NOW), "operation", "other"):
            self.assertNotIn(hidden, json.dumps(result))
        self.assertEqual(result["logs"]["sources"]["cli"]["ok"], 1)
        self.assertEqual(result["audit"]["counts"], dict(passed=3, failed=1, unknown=3))
        self.assertFalse(result["audit"]["ok"])
        self.assertIsNone(result["audit"]["xray"])
        self.assertEqual(result["profiles"]["primary"]["channels"]["backup"], dict(ms=255, loss_pct=5))
        self.assertEqual(result["profiles"]["primary"]["channels"]["main"], dict(ms=None, loss_pct=None))
        self.assertIsNone(result["profiles"]["1"]["active"])
        self.assertEqual(result["profiles"]["1"]["channels"], {})

    def test_maximum_payloads_fit_controller_sockets(self):
        entry = dict(PRIORITY="4", _SYSTEMD_UNIT="udr-vless.service", __REALTIME_TIMESTAMP=str(NOW*10**6),
                     MESSAGE_ID="7d4958e842da4a758f6c1cdc7b36dcc5")
        lines = (json.dumps(entry).encode() + b"\n") * (support.MAX_LOG + 3)
        with patch("vless.support.subprocess.check_output", return_value=lines):
            journal = support.journal()
        self.assertTrue(journal["partial"])
        self.assertEqual(len(journal["events"]), support.MAX_LOG)
        self.assertLess(len(profile_control._line(dict(ok=True, result=journal))), profile_control.LIMIT)
        checks = dict.fromkeys(support.CHANNEL, False)
        data = dict(latency_seconds=120, probe_loss_ratio=.999)
        profile = dict(enabled=True, checks=dict.fromkeys(support.ROUTE, False), channels=dict.fromkeys(chain.ROLES, checks))
        view = dict(enabled=True, ready=True, active="backup", channels=dict.fromkeys(chain.ROLES, data))
        raw = dict(checks=dict.fromkeys(support.SYSTEM, False), profiles=dict.fromkeys(chain.SLOTS, profile))
        with patch.object(support.host_audit, "inspect", return_value=raw), \
                patch.object(support.metrics, "snapshot", return_value=dict(profiles=dict.fromkeys(chain.SLOTS, view))), \
                patch.object(support, "journal", return_value=journal):
            result = support.report(self.root, self.root)
        self.assertEqual(sum(len(x["channels"]) for x in result["profiles"].values()), 72)
        self.assertLess(len(profile_control._line(dict(ok=True, result=result))), profile_control.LIMIT)
