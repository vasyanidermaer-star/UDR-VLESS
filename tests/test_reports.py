import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from vless import config, reports

DAY = reports.DAY
ORIGIN = 21000 * DAY


def sample(active="main", rx=1000, pid=111):
    return {"primary": dict(active=active, channels={
        "main": dict(rx=rx, tx=200, ms=101, pid=pid), "backup": dict(rx=300, tx=400, ms=None, pid=222)
    })}


class ReportsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.runtime = self.root / "run"
        self.runtime.mkdir()

    def test_selected_vpn_routes_require_a_fresh_matching_worker_without_addresses(self):
        path = self.root / "config.json"
        config.save(path, {"main": "private-link"})
        self.assertEqual(reports.vpn_check(self.root, self.runtime), {})
        config.save(path, {"main": "private-link", "routing": {"extra_subnets": "10.9.0.0/24"}})
        version = path.stat().st_mtime_ns
        for offset, age, status, expected in (
                (0, 0, {"ready": True, "missing": []}, True),
                (0, 0, {"ready": True, "missing": ["10.9.0.0/24"]}, False),
                (0, 0, {"ready": False, "missing": []}, False),
                (0, 0, {"error": "private failure"}, False),
                (0, 0, None, None),
                (0, 30, {"ready": True, "missing": []}, None),
                (1, 0, {"ready": True, "missing": []}, None)):
            state = {"generation": version + offset, "stamp": time.monotonic() - age, "routing": status}
            config.save(self.runtime / "state.json", state)
            checks = reports.vpn_check(self.root, self.runtime)
            self.assertEqual(checks, {"vpn_subnets": expected})
            self.assertEqual(reports.warnings({}, checks), ["vpn_subnets"] if expected is False else [])
        # The route check must refresh every minute, independently of slow host checks.
        with patch.object(reports, "observe", return_value=({}, {}, None)), \
                patch.object(reports, "checks", return_value={}) as host, \
                patch.object(reports, "vpn_check", side_effect=[{"vpn_subnets": False}, {"vpn_subnets": True}]), \
                patch.object(time, "time") as wall:
            instance = reports.Collector(self.root, self.runtime)
            for delta, expected in ((0, ["vpn_subnets"]), (60, [])):
                wall.return_value = ORIGIN + delta
                instance.tick()
                view = reports.report(1, self.root, self.runtime)
                self.assertEqual(view["warnings"], expected)
                self.assertNotIn("10.9.0", json.dumps(view))
            host.assert_called_once()

    def test_wired_lan_uses_service_eligibility_and_no_stale_success(self):
        with patch.object(config, "BASE", self.root), patch.object(config, "RUN", self.runtime), \
                patch.object(reports, "observe", return_value=({}, {}, None)), \
                patch.object(reports, "checks", return_value={}), \
                patch.object(reports.lanoffload, "eligible", return_value=True) as eligible, \
                patch.object(reports.lanoffload, "observation", return_value={"lan_tso": True}) as read, \
                patch.object(time, "time") as wall, patch.object(time, "monotonic") as mono:
            wall.return_value, mono.return_value = ORIGIN, 6000
            collector = reports.Collector(self.root, self.runtime)
            collector.tick()
            self.assertEqual(reports.wired_lan_check(self.runtime), {"lan_tso": True})
            read.return_value = {"lan_tso": False}
            self.assertEqual(reports.wired_lan_check(self.runtime, live=True), {"lan_tso": False})
            wall.return_value, mono.return_value = ORIGIN + 60, 6060
            collector.tick()
            eligible.assert_called_once()
            self.assertIn("lan_tso", reports.report(1, self.root, self.runtime)["warnings"])
            wall.return_value, mono.return_value = ORIGIN + 960, 6960
            self.assertEqual(reports.wired_lan_check(self.runtime), {})
            eligible.return_value = False
            read.reset_mock()
            collector.tick()
            self.assertEqual(reports.wired_lan_check(self.runtime, live=True), {})
            read.assert_not_called()
            self.assertNotIn("lan_tso", reports.report(1, self.root, self.runtime)["warnings"])

    def test_missing_worker_needs_three_consecutive_observations_of_same_slot(self):
        collector = reports.Collector(self.root, self.runtime)
        missing = dict(active="unknown", channels={})
        for stamp, slot, expected in ((0, "1", None), (60, "1", None), (120, "2", None),
                                      (180, "2", None), (390, "2", None), (450, "2", None),
                                      (510, "2", False), (570, None, True)):
            records = sample("blocked")
            if slot:
                records[slot] = missing
            checks = collector._workers(records, stamp)
            collector.last = stamp
            self.assertEqual(checks, {"workers": expected})
            self.assertEqual(reports.warnings({}, checks), ["workers"] if expected is False else [])
        self.assertEqual(collector._workers({}, 630), {})

    def test_outage_and_missing_data_are_different(self):
        bucket, previous = {}, {}
        for active in ["main", "backup", "unknown", "main", "blocked"]:
            record = sample(active)
            reports.accumulate(bucket, {"cpu_pct": 12}, record, previous)
            previous = record
        count, data = reports._combine([bucket])
        self.assertEqual(count, 5)
        row = data["primary"]
        self.assertEqual(row["up_pct"], 75)
        self.assertEqual(row["main"], 2)
        self.assertEqual(row["unknown"], 1)
        self.assertEqual(row["blocked"], 1)
        self.assertEqual(row["switches"], 1)
        self.assertEqual(row["main_ms"], 101)
        self.assertIsNone(row["backup_ms"])
        self.assertEqual(row["rx"], 0)

    def test_host_summary_matches_dashboard_and_disk_forecast(self):
        for day in (20998, 20999):
            bucket = {}
            reports.accumulate(bucket, dict(disk_free_bytes=(21006-day) * 2**30), {}, {})
            reports.persist(self.root, dict(day=day, hours={"23": bucket}))
        collector = reports.Collector(self.root, self.runtime)
        values = dict(cpu_pct=40, memory_pct=40, disk_free_bytes=6 * 2**30, conntrack_pct=20)
        with patch.object(reports, "observe", return_value=(values, sample(), {})), \
                patch.object(reports, "checks", return_value={"clock": False, "io": 0}), \
                patch.object(time, "time", return_value=ORIGIN+30), patch.object(time, "monotonic", return_value=100):
            collector.tick()
        summary = config.read(self.runtime / reports.metrics.HEALTH_FILE)
        self.assertEqual(summary, dict(stamp=100, time=ORIGIN+30, complete=True, warnings=2))
        self.assertEqual(reports.report(1, self.root, self.runtime, now=ORIGIN+50)["warnings"],
                         ["forecast", "clock"])

    def test_utc_rollover_persistence_gaps_and_restart(self):
        collector = reports.Collector(self.root, self.runtime)
        now = ORIGIN + DAY - 120
        matrix = [(0, 1000, 111), (0, 1200, 111), (60, 1300, 111),
                  (120, 2500, 222), (180, 10, 222), (360, 2000, 222), (420, 4000, 222)]
        with patch.object(reports, "observe") as source, patch.object(reports, "checks", return_value={"clock": True}), \
                patch.object(time, "time") as wall, patch.object(time, "monotonic") as mono:
            for delta, size, pid in matrix:
                wall.return_value = now + delta
                mono.return_value = 1000 + delta
                source.return_value = {"cpu_pct": 40}, sample("main", size, pid), {"pct": 1}
                collector.tick()
        cold = reports.report(1, self.root, self.runtime, now=now + 422)
        self.assertEqual(cold["samples"], 4)
        self.assertEqual(cold["profiles"]["primary"]["rx"], 2000)
        self.assertEqual(len(cold["hours"]), 24)
        self.assertEqual(cold["hours"][-1]["cpu_pct"], 40)
        self.assertEqual(cold["hours"][-2]["samples"], 2)
        self.assertTrue(cold["fresh"])
        self.assertEqual(reports.report(7, self.root, self.runtime, now=now + 421)["samples"], 6)
        day = reports.report(1, self.root, self.runtime, end_day=21000, now=now + 421)
        self.assertEqual(day["samples"], 2)
        self.assertEqual(day["profiles"]["primary"]["rx"], 300)
        self.assertEqual(day["until"], ORIGIN + DAY)
        self.assertIn("stale", reports.report(7, self.root, self.runtime, now=now + 1200)["warnings"])
        reports.persist(self.root, collector.state)
        self.assertEqual(len(list((self.root / reports.FOLDER).glob("*.json"))), 2)
        self.assertNotIn("pid", json.dumps(collector.state))
        self.assertEqual(reports.report(7, self.root, self.root, now=now + 421)["samples"], 6)

    def test_hourly_file_slots_bounded_and_forecast(self):
        for day in range(20966, 21001):
            bucket = {}
            reports.accumulate(bucket, {"disk_free_bytes": (21080 - day) * 2**20}, sample(), {})
            reports.persist(self.root, {"day": day, "hours": {"0": bucket}})
        self.assertEqual(len(list((self.root / reports.FOLDER).glob("*.json"))), 31)
        data = reports.report(30, self.root, self.runtime, now=ORIGIN)
        self.assertEqual(data["samples"], 30)
        self.assertEqual(data["disk_days_left"], 80)
        self.assertIsNone(reports.forecast([(1, 3), (2, 1)]))
        self.assertIsNone(reports.forecast([(1, 100), (2, 200), (3, 500)]))
        for days in (0, 3, 365, True):
            with self.assertRaises(ValueError):
                reports.report(days, self.root, self.runtime)
        reports.path_for(self.root, 21000).write_text("truncated")
        self.assertEqual(reports.report(1, self.root, self.runtime, now=ORIGIN)["samples"], 0)

    def test_no_sensitive_values_in_speed_or_processes(self):
        reports.record_speed("1", "backup", {"samples": [{"streams": 4, "mbps": 60}],
                                            "target_ip": "private-host", "upload_mbps": 14}, self.root)
        data = reports.report(7, self.root, self.runtime)
        self.assertNotIn("private-host", json.dumps(data))
        self.assertEqual(data["speeds"][0]["download_mbps"], 60)
        for i, name in enumerate(("xray", "xray", "private-host")):
            folder = self.root / str(i + 1)
            folder.mkdir()
            (folder / "comm").write_text(name)
            (folder / "statm").write_text("123 100 8")
        self.assertEqual(reports.processes(self.root), [
            {"name": "xray", "count": 2, "rss_bytes": 200 * os.sysconf("SC_PAGE_SIZE")}])

    def test_host_diagnostics(self):
        values = {"cpu_pct": 92, "memory_pct": 98, "conntrack_pct": 98, "temperature_c": 90,
                  "disk_free_bytes": 1024}
        checks = {"clock": False, "io": 10, "oom": 0, "udr-vless": True, "udr-vless-web": False}
        self.assertEqual(set(reports.warnings(values, checks)),
                         {"cpu_pct", "memory_pct", "conntrack_pct", "temperature_c", "space",
                          "io", "clock", "udr-vless-web"})
        self.assertEqual(reports.warnings({}, {"clock": None}, 2), ["forecast"])
        with patch.object(reports, "_command", side_effect=["active\n", "yes\n", "I/O error\nOOM-KILL:\n"]):
            self.assertEqual(reports.checks(self.root), {"clock": True, "io": 1, "oom": 1, "udr-vless": True})

    def test_observe_empty_config(self):
        config.save(self.root / "config.json", {"rail": "wgclt1"})
        host, rows, _ = reports.observe(self.root, self.runtime)
        self.assertEqual(rows, {})
        self.assertIsNone(host["cpu_pct"])
