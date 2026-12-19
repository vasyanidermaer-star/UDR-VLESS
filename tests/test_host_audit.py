"""Read-only process and TUN identity checks, history redaction, and SSH navigation."""
import io
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from vless import config, dashboard, host_audit as audit


class HostAudit(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.proc, self.net = self.base / "proc", self.base / "net"
        self.runtime = self.base / "run"
        self.runtime.mkdir()
        (self.base / "xray").write_bytes(b"fixture")
        self.opts = {"base": self.base, "runtime": self.runtime, "proc": self.proc, "net": self.net}
        self.entry = dict(main="vless://not-public", backup="vless://another-link", mtu_main=1400, mtu_backup=1400)
        config.save(self.base / "config.json", self.entry)
        self.state = dict(generation=(self.base / "config.json").stat().st_mtime_ns, stamp=time.monotonic(),
                          pbr_ok=True, pids=dict(vlmain=300, vlbackup=400), private="never print this")
        config.save(self.runtime / "state.json", self.state)
        for name, pid in self.state["pids"].items():
            folder = self.proc / str(pid)
            (folder / "fdinfo").mkdir(parents=True)
            (folder / "exe").symlink_to(self.base / "xray")
            (folder / "fdinfo/6").write_text("ino:\t1\niff:\t" + name + "\n")
            dev = self.net / name
            dev.mkdir(parents=True)
            (dev / "tun_flags").write_text("0x5001")
            (dev / "flags").write_text("0x1003")
            (dev / "mtu").write_text("1400")
        row = dict(enabled=True, ok=True, monitor=True, duplicates={"tcp_mss": 0},
                   diagnosis={"channels": {"main": {"status": "up"}, "backup": {"status": "up"}}})
        self.network = dict(version="1.6.0", xray="26.11.9", service_active=True, manifest_ok=True,
                            profiles={"primary": row})
        self.checks = {"installation": True, "units": True, "private_state": True}
        for item, name, value in ((audit.inspection, "system", self.checks),
                                  (audit.selftest, "report", self.network)):
            mock = patch.object(item, name, return_value=value)
            mock.start()
            self.addCleanup(mock.stop)

    def test_channel_binding_requires_the_right_executable_tun_mtu_and_unique_process(self):
        report = audit.inspect(**self.opts)
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["counts"]["unknown"], 0)
        for value in ("vless://", "not-public", "another-link", "300", "400", "never print"):
            self.assertNotIn(value, json.dumps(report))
            self.assertNotIn(value, str(audit.lines(report)))
        (self.proc / "300/fdinfo/6").write_text("iff:\tvlbackup\n")
        (self.net / "vlbackup/flags").write_text("0x1000")
        (self.net / "vlbackup/mtu").write_text("1300")
        report = audit.inspect(**self.opts)
        self.assertFalse(report["ok"])
        channels = report["profiles"]["primary"]["channels"]
        self.assertFalse(channels["main"]["owner"])
        self.assertFalse(channels["backup"]["tun"])
        self.assertFalse(channels["backup"]["mtu"])
        (self.proc / "300/exe").unlink()
        (self.proc / "300/exe").symlink_to(self.base / "config.json")
        with patch.object(audit, "_owner", wraps=audit._owner) as owner:
            row = audit.inspect(**self.opts)["profiles"]["primary"]
            self.assertFalse(row["channels"]["main"]["process"])
            owner.assert_called_once_with(self.proc / "400", "vlbackup")
        self.state["pids"]["vlmain"] = 400
        config.save(self.runtime / "state.json", self.state)
        row = audit.inspect(**self.opts)["profiles"]["primary"]
        self.assertFalse(any(c["process"] for c in row["channels"].values()))

    def test_stale_worker_unavailable_fdinfo_untrusted_install_and_duplicate_rules(self):
        (self.proc / "300/fdinfo/6").unlink()
        self.assertEqual(audit.inspect(**self.opts)["counts"]["unknown"], 1)
        self.network["profiles"]["primary"]["duplicates"]["tcp_mss"] = 1
        self.assertFalse(audit.inspect(**self.opts)["ok"])
        self.state["generation"] -= 1
        config.save(self.runtime / "state.json", self.state)
        with patch.object(audit, "_owner") as owner:
            row = audit.inspect(**self.opts)["profiles"]["primary"]
            self.assertFalse(row["checks"]["fresh"])
            owner.assert_not_called()
        self.checks["installation"] = False
        with patch.object(audit.selftest, "report") as probe:
            self.assertFalse(audit.inspect(**self.opts)["ok"])
            probe.assert_not_called()

    def test_history_is_opt_in_bounded_and_only_returns_a_count(self):
        self.assertNotIn("history_lines", audit.inspect(**self.opts))
        report = audit.inspect(**self.opts, history_input=io.BytesIO(
            b"unrelated\nVLESS://first-private\nvless://second vless://third\n\xff"))
        self.assertFalse(report["ok"])
        self.assertEqual(report["history_lines"], 2)
        for value in ("unrelated", "first-private", "second", "third"):
            self.assertNotIn(value, str(report) + str(audit.lines(report)))
        with self.assertRaises(ValueError):
            audit.history(io.BytesIO(b"x" * (audit.HISTORY_LIMIT + 1)))


class Dashboard(unittest.TestCase):
    def test_frame_wraps_reaches_last_profile_and_strips_control_sequences(self):
        lines = ["active main"] * 40 + [">  8    \x1b[31mactive " + "x" * 70, "last channel"]
        frame, offset, visible = dashboard._frame(lines, "channels", 0, 40, 10, "", "", True)
        self.assertIn(">  8", frame)
        self.assertNotIn("\x1b", frame)
        self.assertGreater(offset, 10)
        self.assertLessEqual(len(frame.splitlines()), 9)
        self.assertLess(max(map(len, frame.splitlines())), 40)
        last, _, _ = dashboard._frame(lines, "channels", offset + visible, 40, 10, "", "")
        self.assertIn("last channel", last)
        self.assertIn("помощь", last)

    def test_navigation_does_not_turn_escape_sequences_into_priority_changes(self):
        read, write = os.pipe()
        try:
            for seq, key in [(b"\x1b[A", "up"), (b"\x1b[B", "down"), (b"\x1b[6~", "n"),
                             (b"\x1b[5~", "p"), (b"\x1b[H", "home"), (b"\x1b[F", "end"), (b"H", "h")]:
                os.write(write, seq)
                self.assertEqual(dashboard._key(read), key)
        finally:
            os.close(write)
            os.close(read)

    def test_services_include_failures_and_hide_unknown_raw_fields(self):
        self.assertIn("Нет свежей", str(dashboard.services({"fresh": False})))
        data = dict(fresh=True, last_sample=1000000, checks={"clock": False, "io": 1, "udr-vless": True},
                    warnings=["clock", "io", "vless://hidden"], conntrack={"count": 11, "max": 80})
        output = "\n".join(dashboard.services(data))
        self.assertIn("11 / 80", output)
        self.assertIn("Часы", output)
        self.assertIn("ошибка", output)
        self.assertNotIn("hidden", output)
