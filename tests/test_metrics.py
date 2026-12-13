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
                "quality": {"vlr1b": {"samples": 20, "failed": 3, "loss_pct": 15}},
                "failure_streak": {"vlr1m": 3, "vlr1b": 0},
                "mtu_actual": {"vlr1b": 1300}, "url": "private-link",
                "telemetry": {"cpu": 22.5, "memory": {"total": 1024, "used": 512},
                              "channels": {"vlr1b": {"rx_bytes": 1000, "cpu": 150, "rss": 1024},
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
            self.assertEqual(rows["1"]["channels"]["backup"]["cpu_ratio"], 1.5)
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

    def test_secondary_sampler_reads_secondary_interfaces(self):
        names, _ = profiles.layout("1")
        with patch.object(telemetry, "interface", return_value=(2, 100, 200)) as interface, \
                patch.object(telemetry, "cpu_total", return_value=None), \
                patch.object(telemetry, "memory", return_value=None):
            output = telemetry.Sampler(names).sample({})
        self.assertEqual([call.args[0] for call in interface.call_args_list], list(names))
        self.assertEqual(set(output["channels"]), set(names))
        self.assertEqual(set(output["series"][0]["channels"]), set(names))
