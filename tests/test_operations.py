"""Operational UI and privacy boundaries without privileged network changes."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from vless import accounting, clients, config, dashboard, events, metrics, telemetry

MAC = "aa:bb:cc:dd:ee:11"
OTHER = "aa:bb:cc:dd:ee:22"
ADDR = "192.168.10.5"


class Operations(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_dhcp_identity_expiry_and_dns_alias(self):
        leases = self.root / "leases"
        hosts = self.root / "hosts"
        hosts.mkdir()
        (hosts / "unifi").write_text(f"{ADDR} alias.example\n192.168.10.6 Printer\n")
        leases.write_text(f"1 {MAC} {ADDR} expired *\n0 {OTHER} {ADDR} wrong-mac *\n"
                          f"0 {MAC} {ADDR} TestLaptop *\n0 {OTHER} 192.168.10.6 * *\n")
        rows = [dict(ip=ADDR, mac=MAC), dict(ip="192.168.10.6", mac=OTHER)]
        clients.attach_names(rows, [leases], hosts)
        self.assertEqual([r["name"] for r in rows], ["TestLaptop", "Printer"])
        self.assertEqual(clients.inventory(rows, "laptop", self.root)[0]["mac"], MAC)

    @patch("shutil.which", return_value="/usr/bin/ipset")
    def test_device_policy_bulk_preserves_unrelated_rules(self, which):
        path = self.root / "config.json"
        config.save(path, {"main": "private", "backup": "private", "rail": "wgclt1",
                           "routing": {"direct_domains": "example.com"}})
        clients.edit([MAC, OTHER, MAC.upper()], "vpn", self.root)
        clients.edit([OTHER], "direct", self.root)
        self.assertEqual(clients.inventory([], "vpn", self.root)[0]["mac"], MAC)
        before = path.read_bytes()
        with self.assertRaises(ValueError):
            clients.edit([MAC, "invalid"], "auto", self.root)
        self.assertEqual(path.read_bytes(), before)
        clients.edit([MAC], "auto", self.root)
        self.assertEqual(config.read(path)["routing"]["devices"], OTHER + " direct")
        self.assertEqual(config.read(path)["routing"]["direct_domains"], "example.com")

    def test_events_are_bounded_and_do_not_echo_request_data(self):
        self.assertIsNone(events.web_action("/api/login?token=private"))
        self.assertFalse(events.record("cli", "vless://secret", True, directory=self.root))
        self.assertFalse(events.record("cli", "set", True, "unknown", self.root))
        with patch.object(events, "MAX_BYTES", 1):
            for name in ("configure", "login", "channels.swap"):
                self.assertTrue(events.record("panel", name, True, directory=self.root))
        self.assertEqual([row["operation"] for row in events.recent(100, self.root)], ["channels.swap", "login"])
        path = self.root / events.JOURNAL
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        with path.open("ab") as stream:
            stream.write(b'{"password":"secret"}\nnot-json\n')
        self.assertNotIn("secret", json.dumps(events.recent(directory=self.root)))

    def test_temperature_and_dashboard(self):
        for i, reading in enumerate(("52560", "61152", "invalid", "9999999")):
            zone = self.root / "thermal" / ("thermal_zone" + str(i))
            zone.mkdir(parents=True)
            (zone / "temp").write_text(reading)
        self.assertEqual(telemetry.temperature(self.root), 61.2)
        host = metrics.snapshot(self.root, self.root)
        self.assertIn("Отключён", "\n".join(dashboard.overview(host)))
        host["profiles"]["primary"] = metrics._profile(True, {"active": "vlmain", "secret": "secret",
            "latency": {"vlmain": 150, "vlbackup": 250}}, config.NAMES)
        output = "\n".join(dashboard.overview(host))
        self.assertNotIn("secret", output)
        self.assertIn("*150 мс", output)
        primary = host["profiles"]["primary"]
        primary["temporary_priority"] = {"role": "main", "until_failure": True}
        primary["channels"]["main"].update(probe_rx=True, probe_age_seconds=35)
        output = "\n".join(dashboard.overview(host))
        self.assertIn("HTTPS 35 с назад", output)
        self.assertIn("до отказа", output)
        with patch.object(config, "BASE", self.root), patch.object(dashboard.profile_control, "request") as send:
            config.save(self.root / "config.json", {"rail": "wgclt1"})
            dashboard._priority("primary", "backup", True)
            send.assert_called_once_with("priority", dict(id="primary", rail="wgclt1", role="backup",
                                                          seconds=0, until_failure=True))

    def test_counters_attribution_wraparound_expiry_and_reassignment(self):
        totals = {"10": {MAC: {"rx": 100, "tx": 999}}}
        previous = {}
        def poll(mac, rx, tx, today=41):
            nonlocal previous
            previous = accounting.accumulate(totals, previous, {ADDR: mac},
                                              {"rx": {ADDR: rx}, "tx": {ADDR: tx}}, today)
        poll(MAC, 20, 10)
        poll(MAC, 30, 50)
        poll(MAC, 0, 0)
        poll(OTHER, 50, 60)
        poll(OTHER, 54, 80, 48)
        self.assertNotIn("10", totals)
        self.assertEqual(accounting.summarize(totals, 7, 48), [{"mac": OTHER, "rx": 4, "tx": 20}])
        self.assertEqual(accounting.summarize(totals, 30, 48)[0], {"mac": MAC, "rx": 10, "tx": 40})
        self.assertNotIn(ADDR, json.dumps(totals))

    @patch("vless.accounting.pbr._run")
    def test_default_off_never_touches_kernel(self, command):
        collector = accounting.Collector(self.root, self.root)
        collector.poll()
        collector.close()
        command.assert_not_called()
        self.assertFalse(accounting.report(30, self.root, self.root)["enabled"])
        for bad in (False, 14, -1, 0):
            with self.assertRaises(ValueError):
                accounting.report(bad, self.root, self.root)
        with self.assertRaises(ValueError):
            accounting.configure("yes", self.root)
        accounting.configure(True, self.root)
        cfg = accounting.settings(self.root)
        self.assertTrue(cfg["enabled"])
        with self.assertRaises(ValueError):
            accounting._layout("bad-key")
        accounting.configure(False, self.root)
        self.assertFalse(accounting.settings(self.root)["enabled"])
