import tempfile
import unittest
from pathlib import Path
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
            self.assertEqual(s.counter_ids(), {})
            s.sample({"vlmain": 1})
            self.assertEqual(s.counter_ids(), {"vlmain":[1, 1, "a"]})
            current = s.sample({"vlmain": 1})
            self.assertEqual(current["cpu"], 70)
            self.assertEqual(current["channels"]["vlmain"]["rx_bps"], 400)
            self.assertEqual(current["channels"]["vlmain"]["tx_bps"], 1600)
            self.assertEqual(current["channels"]["vlmain"]["cpu"], 50)
            reset = s.sample({"vlmain": 2})
            self.assertEqual(s.counter_ids(), {"vlmain":[2, 2, "b"]})
            self.assertIsNone(reset["channels"]["vlmain"]["rx_bps"])
            self.assertIsNone(reset["channels"]["vlmain"]["cpu"])

    def test_dns_regression_is_not_recommended(self):
        rows = [{"mtu": 1400, "mbps": 100, "udp_dns_ok": 3},
                {"mtu": 1380, "mbps": 170, "udp_dns_ok": 1},
                {"mtu": 1420, "mbps": 120, "udp_dns_ok": 3}]
        self.assertEqual(diagnostics.recommend(rows, 1400), 1420)

    def test_tune_never_persists_candidate_and_cleans_override_on_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            saved = root / "config.json"
            diagnostics.config.save(saved, {"mtu": 1400, "mtu_backup": 1380})
            original = saved.read_bytes()
            with patch.multiple(diagnostics.config, BASE=root, RUN=root), \
                 patch("vless.diagnostics.state_for", return_value={"latency": {"vlbackup": 40}}), \
                 patch("vless.diagnostics.wait_candidate", return_value={"latency": {"vlbackup": 40}}), \
                 patch("vless.diagnostics.safe", return_value=True), \
                 patch("vless.diagnostics.config.resolve", return_value="192.0.2.1"), \
                 patch("vless.diagnostics.score", side_effect=RuntimeError("test interruption")):
                with self.assertRaises(RuntimeError):
                    diagnostics.tune("backup")
            self.assertEqual(saved.read_bytes(), original)
            self.assertFalse((root / "mtu-test.json").exists())

    def test_tune_success_and_original_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            saved = root / "config.json"
            diagnostics.config.save(saved, {"mtu": 1400})
            original = saved.read_bytes()
            with patch.multiple(diagnostics.config, BASE=root, RUN=root), \
                 patch("vless.diagnostics.CANDIDATES", (1380, 1400)), \
                 patch("vless.diagnostics.state_for", return_value={"latency": {"vlbackup": 40}}), \
                 patch("vless.diagnostics.wait_candidate", return_value={"latency": {"vlbackup": 40}}), \
                 patch("vless.diagnostics.safe", return_value=True), \
                 patch("vless.diagnostics.config.resolve", return_value="192.0.2.1"), \
                 patch("vless.diagnostics.score", side_effect=[100, 120]):
                result = diagnostics.tune("backup")
            self.assertEqual(result["recommended"], 1380)
            self.assertEqual(result["samples"][1]["udp_dns_ok"], 3)
            self.assertEqual(saved.read_bytes(), original)
            self.assertFalse((root / "mtu-test.json").exists())
