import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from vless import diagnostics, telemetry


class DoHTiming(unittest.TestCase):
    def setUp(self):
        self.cfg = dict(dns={"router": True, "mode": "doh"}, main="a", backup="b")
        self.state = dict(pbr_ok=True, kill_switch=True, active="vlmain", pids={"vlmain": 42},
                          dns={"active": "vlmain", "error": None})

    def test_requires_fresh_protected_active_doh(self):
        with patch.object(diagnostics, "channel") as channel, \
                patch.object(diagnostics.dnswire, "DoHPool") as pool:
            channel.return_value = (self.cfg, self.state, 1, "vlmain")
            self.assertEqual(diagnostics._doh_target(), (("vlmain", "1.1.1.1", "cloudflare-dns.com"), 1, 42))
            for invalid in (dict(kill_switch=False), dict(pbr_ok=False), dict(active="eth3"), dict(active=None),
                            dict(dns={"error": "failed"}), dict(dns={"active": "vlbackup"}),
                            dict(mtu_test=True), dict(wan_until=99999), dict(pids={})):
                channel.return_value = (self.cfg, dict(self.state, **invalid), 1, "vlmain")
                with self.assertRaises(ValueError):
                    diagnostics.doh_test()
            for wrong in (dict(router=True, mode="dot"), dict(router=False), dict(intercept=True, intercept_target="router")):
                channel.return_value = (dict(self.cfg, dns=wrong), self.state, 1, "vlmain")
                with self.assertRaises(ValueError):
                    diagnostics.doh_test()
            pool.assert_not_called()

    def test_discards_samples_on_switch_or_restart(self):
        old = (self.cfg, self.state, 1, "vlmain")
        for changed in ((self.cfg, self.state, 2, "vlmain"),
                        (self.cfg, dict(self.state, pids={"vlmain": 99}), 1, "vlmain")):
            with patch.object(diagnostics, "channel", side_effect=[old, old, changed]), \
                    patch.object(diagnostics.dnswire, "DoHPool") as pool, \
                    patch.object(diagnostics, "_doh_sample", return_value=33) as measure:
                with self.assertRaisesRegex(ValueError, "изменились"):
                    diagnostics.doh_test()
                self.assertEqual(measure.call_count, 3)
                pool.return_value.close.assert_called_once_with()

    def test_failure_is_reported_without_diverting_queries_or_disclosing_endpoints(self):
        with patch.object(diagnostics, "channel", return_value=(self.cfg, self.state, 1, "vlmain")), \
                patch.object(diagnostics.dnswire.DoHPool, "warm"), \
                patch.object(diagnostics.dnswire, "query_upstream", side_effect=OSError("private")) as network:
            result = diagnostics.doh_test()
        self.assertFalse(result["ok"])
        self.assertTrue(all(row["max_ms"] is None for row in result["rounds"]))
        self.assertEqual(network.call_count, 9)
        for call in network.call_args_list:
            self.assertEqual(call.args[:3], ("vlmain", "1.1.1.1", "cloudflare-dns.com"))
            self.assertEqual(call.args[4], "doh")
            self.assertEqual(diagnostics.dnswire.question(call.args[3])[0][0], (b"translate", b"google", b"com"))
        for value in ("private", "1.1.1.1", "cloudflare-dns.com"):
            self.assertNotIn(value, str(result))

    def test_cli_reports_incomplete_measurement(self):
        import argparse
        import ctl
        from io import StringIO
        from contextlib import redirect_stdout
        args = argparse.Namespace(cmd="dns", off=False, config=None, test_doh=True)
        with patch("vless.tool_control.request", return_value=dict(ok=False)) as request, \
                redirect_stdout(StringIO()):
            with self.assertRaises(SystemExit) as exc:
                ctl.dispatch(args)
            self.assertEqual(exc.exception.code, 1)
            request.assert_called_once_with("dns-test", {})


class DiagnosticsTest(unittest.TestCase):
    def test_recommendation_requires_baseline_and_margin(self):
        rows = [{"mtu": 1400, "mbps": 100}, {"mtu": 1380, "mbps": 108}, {"mtu": 1500, "mbps": None}]
        self.assertEqual(diagnostics.recommend(rows, 1400), 1400)
        rows[1]["mbps"] = 120
        self.assertEqual(diagnostics.recommend(rows, 1400), 1380)
        self.assertEqual(diagnostics.recommend(rows, 1460), 1460)

    def test_timing_includes_first_failure_but_keeps_retry_latency(self):
        with patch("vless.monitor.time.monotonic_ns", side_effect=[1000000000, 3224000000]), \
                patch("vless.monitor.probe_result", return_value=(224, ["tls_handshake"])) as probe:
            value = diagnostics.probe_details("vlmain")
        probe.assert_called_once_with("vlmain")
        self.assertEqual(value, dict(https_ms=224, https_total_ms=2224, failed_stages=["tls_handshake"]))

    def test_timing_projection_only_accepts_bounded_fields(self):
        for stages in ("private", [None, "private"], [{}, ["tls_handshake"]], None, ["private"] * 1000):
            value = diagnostics.probe_fields(dict(https_ms=True, https_total_ms=-2, failed_stages=stages))
            self.assertEqual(value, dict(https_ms=None, https_total_ms=None, failed_stages=[]))

    def test_diagnostics_detects_restart(self):
        with patch("vless.diagnostics.bench.snapshot", side_effect=[((1,), 0), ((2,), 0)]), \
             patch("vless.diagnostics.safe", return_value=None):
            with self.assertRaises(ValueError):
                diagnostics.diagnose("main")

    def test_doh_is_bound_and_checks_the_actual_question_and_record(self):
        query = diagnostics._question()
        answer = query[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + query[12:]
        record = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + b"\xc0\x00\x02\x01"
        with patch.object(diagnostics, "_question", return_value=query), \
                patch.object(diagnostics.subprocess, "run") as call:
            with self.assertRaises(ValueError):
                diagnostics.doh_probe("eth3")
            call.assert_not_called()
            call.return_value.returncode = 0
            call.return_value.stdout = answer + record
            self.assertTrue(diagnostics.doh_probe("vlr1e1"))
            args = call.call_args.args[0]
            self.assertEqual(call.call_args.kwargs["input"], query)
            self.assertEqual(args[args.index("--interface")+1], "if!vlr1e1")
            self.assertNotIn("-k", args)
            self.assertNotIn("--location", args)
            self.assertEqual(args[-1], "https://1.1.1.1/dns-query")
            for bad in (b"", answer, answer + record[:-1], answer + record.replace(b"\xc0\x0c", b"\xc0\x14"),
                        bytes([answer[0]^1]) + answer[1:] + record, answer.replace(b"example", b"changed") + record):
                call.return_value.stdout = bad
                self.assertFalse(diagnostics.doh_probe("vlmain"))
            call.return_value.stdout = answer + record
            call.return_value.returncode = 28
            self.assertFalse(diagnostics.doh_probe("vlbackup"))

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
