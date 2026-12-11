import unittest
from unittest.mock import patch
from vless import diagnostics, telemetry


class DiagnosticsTest(unittest.TestCase):
    def test_recommendation_requires_baseline_and_margin(self):
        rows = [{"mtu": 1400, "mbps": 100}, {"mtu": 1380, "mbps": 108}, {"mtu": 1500, "mbps": None}]
        self.assertEqual(diagnostics.recommend(rows, 1400), 1400)
        rows[1]["mbps"] = 120
        self.assertEqual(diagnostics.recommend(rows, 1400), 1380)
        self.assertEqual(diagnostics.recommend(rows, 1460), 1460)

    def test_diagnostics_detects_restart(self):
        with patch("vless.diagnostics.bench.snapshot", side_effect=[((1,), 0), ((2,), 0)]), \
             patch("vless.diagnostics.safe", return_value=None):
            with self.assertRaises(ValueError):
                diagnostics.diagnose("main")

    def test_sampler_rates_and_reset(self):
        with patch("vless.telemetry.time.monotonic", side_effect=[1, 3, 5]), \
             patch("vless.telemetry.cpu_total", side_effect=[(100, 50), (200, 80), (300, 100)]), \
             patch("vless.telemetry.memory", return_value={"total": 100, "used": 50}), \
             patch("vless.telemetry.interface", side_effect=[(1, 100, 200), None, (1, 200, 600), None, (2, 1, 1), None]), \
             patch("vless.telemetry.process", side_effect=[((1, "a"), 1, 100), ((1, "a"), 2, 100), ((2, "b"), 0, 100)]):
            s = telemetry.Sampler()
            s.sample({"vlmain": 1})
            current = s.sample({"vlmain": 1})
            self.assertEqual(current["cpu"], 70)
            self.assertEqual(current["channels"]["vlmain"]["rx_bps"], 400)
            self.assertEqual(current["channels"]["vlmain"]["tx_bps"], 1600)
            self.assertEqual(current["channels"]["vlmain"]["cpu"], 50)
            reset = s.sample({"vlmain": 2})
            self.assertIsNone(reset["channels"]["vlmain"]["rx_bps"])
            self.assertIsNone(reset["channels"]["vlmain"]["cpu"])
