"""Hourly channel statistics are based on non-overlapping measurements, never on a sliding mean."""
import csv
import io
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from vless import channel_history, config, metrics, monitor, profiles, reports

NOW = 21345 * reports.DAY + 120
CONFIG = dict(main="vless://private-primary", backup="vless://private-backup")


def reading(key, available=True, pid=111, size=1000, counters=None):
    return dict(key=key, available=available, ms=111 if available else None,
                pid=pid, rx=size, tx=2*size, counters=counters)


def record(data, active="main"):
    return {"primary":{"active":active, "channels":{"main":data}}}


class ChannelDay(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.runtime = self.root / "run"
        self.runtime.mkdir()
        config.save(self.root / "config.json", CONFIG)
        self.key = channel_history.identities("primary", CONFIG)["main"]

    def history(self, now=NOW):
        return reports.channels(self.root, self.runtime, now=now)

    def test_exact_counters_across_overlapping_windows_and_deferred_checks(self):
        monitor_window = monitor.ProbeWindow()
        monitor_window.observe(0, 100, [])
        first = reading(self.key, counters=monitor_window.counters())
        for i in range(12):
            monitor_window.observe(5 + i*5, 120 if i % 4 else None, ["tls"])
        # Three failed checks out of twelve completed since the first snapshot.
        second = reading(self.key, counters=monitor_window.counters(), size=1234)
        monitor_window.skipped += 9
        monitor_window.observe(65, 200, ["tcp_connect"])
        third = reading(self.key, counters=monitor_window.counters(), size=1500)
        hour = {}
        reports.accumulate(hour, {}, record(second), record(first))
        reports.accumulate(hour, {}, record(third, "backup"), record(second))
        out = channel_history.profile("primary", CONFIG, [hour])
        item = out["channels"]["main"]["total"]
        self.assertEqual((item["probes"], item["failed"], item["loss_pct"]), (13, 3, 23.08))
        self.assertEqual((item["deferred"], item["ms"]), (9, 128))
        self.assertEqual((item["minutes"], item["up_pct"], item["active_minutes"]), (2, 100, 1))
        self.assertEqual((item["rx"], item["tx"], item["traffic_minutes"]), (500, 1000, 2))
        self.assertEqual(out["main_pct"], 50)
        self.assertIsNone(out["channels"]["backup"]["total"]["up_pct"])
        self.assertEqual(monitor_window.stats(1000)["samples"], 0)
        self.assertEqual(monitor_window.counters()[1:], [14, 3, 1380, 9])

    def test_clock_rollover_resets_no_data_and_weighted_aggregates(self):
        before = reading(self.key, counters=[1, 0, 0, 0, 0])
        ok = reading(self.key, counters=[1, 10, 0, 1000, 0], size=1050)
        gap = reading(self.key, available=None, counters=None, pid=None)
        fail = reading(self.key, available=False, counters=[1, 11, 1, 1000, 0], size=1060)
        past, current = {}, {}
        reports.accumulate(past, {}, record(ok), record(before))
        reports.accumulate(current, {}, record(fail, "blocked"), record(ok))
        reports.accumulate(current, {}, record(gap, "unknown"), record(fail, "blocked"))
        day = NOW // reports.DAY
        reports.persist(self.root, dict(day=day-1, hours={"0":past, "23":past}))
        config.save(self.runtime / reports.FILE, dict(day=day, hours={"0":current, "1":past}, time=NOW))
        result = self.history()
        self.assertTrue(result["fresh"])
        self.assertEqual(result["start"], day * reports.DAY - 23 * 3600)
        self.assertFalse(self.history(NOW + 151)["fresh"])
        profile = result["profiles"]["primary"]
        self.assertEqual((profile["main_pct"], profile["route_minutes"], profile["unknown_minutes"]), (50, 2, 1))
        data = profile["channels"]["main"]
        self.assertEqual(data["hours"][:-2], [None]*22)
        self.assertEqual([x["up_pct"] for x in data["hours"][-2:]], [100, 0])
        self.assertIsNone(data["hours"][-1]["ms"])
        self.assertEqual(data["total"]["loss_pct"], 9.09)
        self.assertEqual(data["total"]["ms"], 100)
        self.assertEqual(data["total"]["rx"], 60)
        self.assertEqual(data["total"]["up_pct"], 50)
        self.assertNotIn(self.key, json.dumps(result))
        self.assertNotIn("private", json.dumps(result))
        self.assertNotIn(self.key, json.dumps(reports.report(1, self.root, self.runtime, now=NOW)))

    def test_seven_and_thirty_day_rolling_window_csv_and_weighted_totals(self):
        day = NOW // reports.DAY
        ok, failed, old = {}, {}, {}
        previous = reading(self.key, counters=[9, 0, 0, 0, 0])
        for bucket, key, checks, bad in [(ok, self.key, 9, 0), (failed, self.key, 1, 1), (old, "other", 100, 0)]:
            reports.accumulate(bucket, {}, record(reading(key, bad == 0,
                               counters=[9, checks, bad, (checks - bad) * 50, 0])), record(previous))
        reports.persist(self.root, dict(day=day-30, hours={"0":ok, "1":ok}))
        reports.persist(self.root, dict(day=day-7, hours={"0":ok, "1":failed, "2":ok, "3":old}))
        config.save(self.runtime / reports.FILE, dict(day=day, hours={"0":failed, "1":ok}, time=NOW))
        for duration in (7, 30):
            data = reports.channels(self.root, self.runtime, now=NOW, days=duration)
            self.assertEqual(data["start"], (day-duration)*reports.DAY + 3600)
            self.assertEqual(data["step_seconds"], 86400)
            main = data["profiles"]["primary"]["channels"]["main"]
            self.assertEqual(len(main["hours"]), duration)
            self.assertIsNone(main["hours"][1])
            self.assertEqual(main["total"]["probes"], 11 if duration == 7 else 29)
            self.assertEqual(main["total"]["ms"], 50)
            if duration == 7:
                self.assertEqual(main["hours"][0]["loss_pct"], 10)
                self.assertEqual(main["hours"][0]["up_pct"], 50)
            content = reports.channel_csv(data)
            self.assertNotIn(self.key, content)
            self.assertNotIn("private", content)
            rows = list(csv.DictReader(io.StringIO(content)))
            self.assertEqual(len(rows), 2*duration)
            self.assertEqual(rows[1]["ms"], "")
            self.assertEqual(rows[duration-1]["failed"], "1")
            self.assertTrue(rows[-1]["until_utc"].endswith("T00:02:00Z"))
            summary = reports.report(duration, self.root, self.runtime, now=NOW, rolling=True)
            self.assertEqual(summary["from"], data["start"])
            self.assertEqual(summary["samples"], 4 if duration == 7 else 6)
        for bad in (True, 31, 0, 7.0):
            with self.assertRaises(ValueError):
                reports.channels(self.root, self.runtime, days=bad)

    def test_stats_cli_default_week_custom_days_and_csv(self):
        import ctl
        parser = ctl.argument_parser()
        def run(*args):
            with patch.object(ctl, "BASE", self.root), patch.object(config, "RUN", self.runtime), \
                    patch("sys.stdout", new_callable=io.StringIO) as out:
                ctl.dispatch(parser.parse_args(["stats", *args]))
                return out.getvalue()
        self.assertEqual(json.loads(run())["days"], 7)
        self.assertEqual(json.loads(run("5"))["days"], 5)
        self.assertEqual(json.loads(run("--channels"))["days"], 1)
        self.assertEqual(len(run("--channels", "--days", "30", "--csv").splitlines()), 61)

    def test_shared_profiles_only_count_route_time(self):
        snapshot = dict(profiles={"1": dict(enabled=True, active="backup", ready=True,
                                            channels={"main": {}, "backup": {}})}, host={})
        def fake(base, runtime, *, sources):
            sources["1"] = ({"shared": ["backup", "main"]}, {})
            return snapshot
        with patch.object(metrics, "snapshot", side_effect=fake), patch.object(reports, "conntrack", return_value={"pct": 0}):
            _, rows, _ = reports.observe(self.root, self.runtime)
        self.assertEqual(rows["1"], dict(active="backup", channels={}))

    def test_no_delta_on_restart_reset_gap_or_endpoint_change(self):
        old = reading(self.key, counters=[1, 12, 4, 800, 2])
        for variant in (dict(pid=222, counters=[2, 15, 5, 1300, 2]), dict(rx=0, tx=0, counters=[1, 1, 0, 10, 0]),
                         dict(key="changed", counters=[1, 20, 6, 1400, 3])):
            hour = {}
            reports.accumulate(hour, {}, record(dict(old, **variant)), record(old))
            item = channel_history.profile("primary", CONFIG, [hour])["channels"]["main"]["total"]
            self.assertEqual(item["probes"], 0)
            self.assertIsNone(item["loss_pct"])
            self.assertIsNone(item["rx"])
            self.assertIsNone(item["ms"])
        self.assertEqual(channel_history.bytes_delta(old, old), dict(rx=0, tx=0))
        prior = dict(old, counter_id=[1, 111, "start"])
        for identity in ([2, 111, "start"], [1, 111, "new"], None):
            new = dict(old, rx=5000, tx=9000, counter_id=identity)
            self.assertEqual(channel_history.bytes_delta(new, prior), {})
        hour = {}
        reports.accumulate(hour, {}, record(old), {})
        config.save(self.runtime / reports.FILE, dict(day=NOW//reports.DAY, hours={"0":hour}, time=NOW))
        config.save(self.root / "config.json", dict(CONFIG, main="vless://replacement"))
        self.assertEqual(self.history()["profiles"]["primary"]["channels"]["main"]["hours"], [None]*24)

    def test_snapshot_uses_only_the_matching_generation_and_retains_no_endpoint(self):
        path = self.root / "config.json"
        state = dict(generation=path.stat().st_mtime_ns, stamp=time.monotonic(), active="vlmain",
                     pids={"vlmain":4242}, latency={"vlmain":80, "vlbackup":None},
                     quality={"vlmain":{"source":"rx"}, "vlbackup":{"source":"backoff"}},
                     probe_totals={"vlmain":[2, 3, 0, 240, 2]})
        config.save(self.runtime / "state.json", state)
        with patch.object(reports, "conntrack", return_value={"pct":10}):
            _, rows, _ = reports.observe(self.root, self.runtime)
            row = rows["primary"]["channels"]
            self.assertTrue(row["main"]["available"])
            self.assertIsNone(row["main"]["ms"])
            self.assertEqual(row["main"]["counters"], [2, 3, 0, 240, 2])
            self.assertFalse(row["backup"]["available"])
            public = metrics.snapshot(self.root, self.runtime)
            self.assertNotIn("private", json.dumps(public))
            self.assertNotIn("probe_totals", json.dumps(public))
            self.assertNotIn("4242", json.dumps(public))
            config.save(self.runtime / "state.json", dict(state, generation=0))
            _, missing, _ = reports.observe(self.root, self.runtime)
        self.assertEqual(missing["primary"]["active"], "unknown")
        main = missing["primary"]["channels"]["main"]
        self.assertTrue(all(main[name] is None for name in ("available", "ms", "pid", "counters")))

    def test_profiles_extras_malformed_and_legacy_history(self):
        extra = dict(link="vless://private-extra", ip="192.0.2.10", mtu=1400)
        other = dict(CONFIG, enabled=True, standbys=[extra])
        keys = channel_history.identities("1", other)
        self.assertNotEqual(keys["main"], self.key)
        rows = {"primary":{"main":dict(key=self.key, unknown="secret")}, "1":{"extra1":None}}
        malformed = [{"profiles":{"primary":{"main":2}}}, {"channels":rows}, {"channels":[]}, {"channels":{"primary":[1]}}]
        profile = channel_history.profile("primary", CONFIG, malformed)
        self.assertEqual(profile["route_minutes"], 2)
        self.assertEqual(profile["channels"]["main"]["hours"], [None]*4)
        self.assertNotIn("secret", json.dumps(profile))
        with patch.object(profiles, "read_registry", return_value={"1":other, "2":dict(other, enabled=False)}):
            result = self.history()
        self.assertEqual(set(result["profiles"]), {"primary","1"})
        self.assertEqual(set(result["profiles"]["1"]["channels"]), {"main", "backup", "extra1"})
        self.assertNotIn("192.0.2.10", json.dumps(result))
