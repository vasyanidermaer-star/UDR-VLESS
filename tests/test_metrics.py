import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from vless import config, metrics, profiles, telemetry


class TestMetrics(unittest.TestCase):
    def test_profiles_use_own_samples_and_omit_stale_data(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            run = root / "run"
            run.mkdir()
            (run / "profile-1").mkdir()
            (run / "profile-2").mkdir()
            main_config = root / "config.json"
            registry = root / profiles.REGISTRY
            config.save(main_config, {"main": "private-link"})
            config.save(registry, {"1": {"enabled": True, "main": "private-link"},
                                   "2": {"enabled": False}, "3": {"enabled": True}})
            now = time.monotonic()
            config.save(run / "state.json", {
                "generation": main_config.stat().st_mtime_ns, "stamp": now - 60,
                "active": "vlmain", "latency": {"vlmain": 2},
            })
            state = {
                "generation": registry.stat().st_mtime_ns, "stamp": now,
                "active": "vlr1b", "latency": {"vlr1m": float("inf"), "vlr1b": 125},
                "quality": {"vlr1b": {"samples": 20, "failed": 3, "loss_pct": 15, "last_total_ms": 2125}},
                "failure_streak": {"vlr1m": 3, "vlr1b": 0},
                "mtu_actual": {"vlr1b": 1300}, "url": "private-link",
                "telemetry": {"cpu": 22.5, "memory": {"total": 1024, "used": 512},
                              "channels": {"vlr1b": {"rx_bytes": 1000, "cpu": 150, "rss": 1024,
                                            "memory_limit_bytes": 201326592, "memory_current_bytes": 2000, "oom_kills": 2},
                                           "vlmain": {"rx_bytes": 999999}}},
            }
            config.save(run / "profile-1" / "state.json", state)
            config.save(run / "profile-2" / "state.json", state)
            result = metrics.snapshot(root, run)
            rows = result["profiles"]
            self.assertTrue(rows["primary"]["enabled"])
            self.assertFalse(rows["primary"]["ready"])
            self.assertFalse(rows["primary"]["channels"]["main"]["up"])
            self.assertFalse(rows["2"]["ready"])
            self.assertFalse(rows["3"]["ready"])
            self.assertEqual(rows["1"]["active"], "backup")
            self.assertEqual(rows["1"]["channels"]["main"]["probe_failure_streak"], 3)
            self.assertEqual(rows["1"]["channels"]["backup"]["probe_failure_streak"], 0)
            self.assertIsNone(rows["2"]["channels"]["main"]["probe_failure_streak"])
            self.assertIn('udr_vless_channel_probe_failure_streak{profile="1",role="main"} 3', metrics.prometheus(result))
            self.assertEqual(rows["1"]["channels"]["backup"]["probe_loss_ratio"], 0.15)
            self.assertEqual(rows["1"]["channels"]["backup"]["probe_samples"], 20)
            self.assertEqual(rows["1"]["channels"]["backup"]["latency_seconds"], 0.125)
            self.assertEqual(rows["1"]["channels"]["backup"]["probe_duration_seconds"], 2.125)
            self.assertIsNone(rows["2"]["channels"]["main"]["probe_duration_seconds"])
            self.assertIn('udr_vless_channel_probe_duration_seconds{profile="1",role="backup"} 2.125',
                          metrics.prometheus(result))
            self.assertEqual(rows["1"]["channels"]["backup"]["cpu_ratio"], 1.5)
            self.assertEqual(rows["1"]["channels"]["backup"]["memory_current_bytes"], 2000)
            self.assertEqual(rows["1"]["channels"]["backup"]["memory_limit_bytes"], 201326592)
            self.assertIn('udr_vless_channel_oom_kills_total{profile="1",role="backup"} 2', metrics.prometheus(result))
            self.assertIsNone(rows["2"]["channels"]["main"]["memory_limit_bytes"])
            self.assertIsNone(rows["1"]["channels"]["main"]["latency_seconds"])
            self.assertEqual(result["host"]["cpu_ratio"], 0.225)
            self.assertNotIn("private-link", json.dumps(result, allow_nan=False))
            output = metrics.prometheus(result)
            self.assertIn('# TYPE udr_vless_channel_receive_bytes_total counter\n', output)
            self.assertIn('udr_vless_channel_receive_bytes_total{profile="1",role="backup"} 1000\n', output)
            self.assertIn('udr_vless_channel_up{profile="primary",role="main"} 0\n', output)
            self.assertNotIn("999999", output)
            state["generation"] -= 1
            config.save(run / "profile-1" / "state.json", state)
            self.assertFalse(metrics.snapshot(root, run)["profiles"]["1"]["ready"])

    def test_doh_is_informational_and_only_reports_fresh_active_checks_without_addresses(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            run = root / "run"
            run.mkdir()
            path = root / "config.json"
            config.save(path, {"main": "private-link"})
            now = 200.0
            sample = dict(ok=False, stamp=now-20, resolvers={
                "primary": dict(ms=32, error=None, name="private-name"),
                "secondary": dict(ms=None, error="doh_http", address="private-ip"),
                "other": dict(ms=55)})
            state = dict(generation=path.stat().st_mtime_ns, stamp=now, active="vlmain",
                         latency={"vlmain": 150, "vlbackup": 210},
                         quality={name: dict(doh=sample) for name in config.NAMES})
            def read():
                config.save(run / "state.json", state)
                with patch.object(metrics.time, "monotonic", return_value=now):
                    data = metrics.snapshot(root, run)
                self.assertNotIn("private", json.dumps(data))
                output = metrics.prometheus(data)
                return data["profiles"]["primary"]["channels"]["main"], output
            values, output = read()
            self.assertTrue(values["up"])
            self.assertFalse(values["doh_ok"])
            self.assertTrue(values["doh_primary_ok"])
            self.assertFalse(values["doh_secondary_ok"])
            rows = [r for r in output.splitlines() if r.startswith("udr_vless_channel_doh_")]
            self.assertEqual(len(rows), 4)
            self.assertTrue(all('profile="primary",role="main"' in r for r in rows))
            self.assertIn('udr_vless_channel_doh_secondary_ok{profile="primary",role="main"} 0', rows)
            self.assertEqual(values["doh_age_seconds"], 20)
            sample.pop("resolvers")
            values, output = read()
            self.assertNotIn("udr_vless_channel_doh_primary_ok{", output)
            self.assertIsNone(values["doh_secondary_ok"])
            for stamp in (now-76, now+1, None, "invalid"):
                sample["stamp"] = stamp
                values, output = read()
                self.assertIsNone(values["doh_ok"])
                self.assertNotIn("udr_vless_channel_doh_ok{", output)

    def test_kill_switch_and_health_cannot_stay_green_across_revisions_or_missing_readings(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            settings = path / "config.json"
            config.save(settings, dict(main="private-link", rail="wgclt1"))
            now, wall = time.monotonic(), time.time()
            data = dict(generation=settings.stat().st_mtime_ns, stamp=now, pbr_ok=True, active="vlmain",
                        latency=dict(vlmain=105, vlbackup=400), kill_switch=True)
            health = dict(complete=True, warnings=0, stamp=now, time=wall)

            def read(**kwargs):
                config.save(path / "state.json", dict(data, **kwargs))
                return metrics.snapshot(path, path)

            self.assertIsNone(read()["health"]["issues"])
            config.save(path / metrics.HEALTH_FILE, health)
            ok = read()
            self.assertEqual(ok["health"], dict(complete=True, healthy=True, issues=0, status="ok"))
            self.assertIn('udr_vless_kill_switch{profile="primary"} 1', metrics.prometheus(ok))
            self.assertIn("udr_vless_issues 0", metrics.prometheus(ok))
            self.assertEqual(read(kill_switch=False)["health"]["status"], "critical")
            native = read(kill_switch=False, native_mode="ipv6", native_until=now + 20)
            self.assertEqual(native["health"], dict(complete=True, healthy=False, issues=1, status="warning"))
            self.assertIn('udr_vless_native_ipv6{profile="primary"} 1', metrics.prometheus(native))
            self.assertIn('udr_vless_native_ipv4{profile="primary"} 0', metrics.prometheus(native))
            self.assertIn('udr_vless_kill_switch{profile="primary"} 0', metrics.prometheus(native))
            self.assertEqual(read(kill_switch=False, native_mode="ipv6", native_until=now - 1)["health"]["status"], "critical")
            for changes in (dict(stamp=now-26), dict(generation=1), dict(kill_switch="yes"),
                            dict(pbr_ok=False), dict(wan_until=now-5)):
                state = read(**changes)
                self.assertIsNone(state["profiles"]["primary"]["kill_switch"])
                self.assertNotIn("udr_vless_kill_switch{", metrics.prometheus(state))
                self.assertEqual(state["health"]["status"], "unknown")
                self.assertIsNone(state["health"]["healthy"])
            wan = read(active=None, wan_until=now+12)
            self.assertIs(wan["profiles"]["primary"]["kill_switch"], False)
            self.assertEqual(wan["health"], dict(complete=True, healthy=False, issues=1, status="critical"))
            down = read(active=None, latency={})
            self.assertIs(down["profiles"]["primary"]["kill_switch"], True)
            self.assertEqual(down["health"]["issues"], 2)
            self.assertEqual(down["health"]["status"], "critical")
            config.save(path / metrics.HEALTH_FILE, dict(health, warnings=2, complete=False))
            self.assertEqual(read(latency=dict(vlmain=250))["health"],
                             dict(complete=False, healthy=False, issues=3, status="warning"))
            for changes in (dict(stamp=now+90), dict(time=wall-152), dict(warnings=True), dict(warnings=-1)):
                config.save(path / metrics.HEALTH_FILE, dict(health, **changes))
                self.assertEqual(read()["health"], dict(complete=False, healthy=None, issues=None, status="unknown"))

    def test_secondary_sampler_reads_secondary_interfaces(self):
        names, _ = profiles.layout("1")
        with patch.object(telemetry, "interface", return_value=(2, 100, 200)) as interface, \
                patch.object(telemetry, "cpu_total", return_value=None), \
                patch.object(telemetry, "memory", return_value=None):
            output = telemetry.Sampler(names).sample({})
        self.assertEqual([call.args[0] for call in interface.call_args_list], list(names))
        self.assertEqual(set(output["channels"]), set(names))
        self.assertEqual(set(output["series"][0]["channels"]), set(names))
