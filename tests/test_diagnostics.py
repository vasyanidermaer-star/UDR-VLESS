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
            keys = (("vlmain", "1.1.1.1", "cloudflare-dns.com"), ("vlmain", "9.9.9.9", "dns.quad9.net"))
            self.assertEqual(diagnostics._doh_target(), (keys, 1, 42))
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
            with patch.object(diagnostics, "channel", side_effect=[old, old, old, changed]), \
                    patch.object(diagnostics.dnswire, "DoHPool") as pool, \
                    patch.object(diagnostics, "_doh_sample", return_value=(33, None)) as measure:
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
        self.assertFalse(result["primary_ok"])
        self.assertFalse(result["secondary"]["ok"])
        self.assertEqual(network.call_count, 18)
        for index, call in enumerate(network.call_args_list):
            target = ("1.1.1.1", "cloudflare-dns.com") if index < 9 else ("9.9.9.9", "dns.quad9.net")
            self.assertEqual(call.args[:3], ("vlmain", *target))
            self.assertEqual(call.args[4], "doh")
            self.assertEqual(diagnostics.dnswire.question(call.args[3])[0][0], (b"translate", b"google", b"com"))
        for value in ("private", "1.1.1.1", "cloudflare-dns.com", "9.9.9.9", "dns.quad9.net"):
            self.assertNotIn(value, str(result))

    def test_reserved_failure_is_visible_even_with_nine_primary_successes(self):
        def sample(key, kind, pool, start):
            return (123, None) if key[1] == "1.1.1.1" else (None, "doh_unsupported")
        with patch.object(diagnostics, "channel", return_value=(self.cfg, self.state, 1, "vlmain")), \
                patch.object(diagnostics.dnswire.DoHPool, "warm"), \
                patch.object(diagnostics, "_doh_sample", side_effect=sample) as send:
            result = diagnostics.doh_test()
        self.assertTrue(result["primary_ok"])
        self.assertFalse(result["ok"])
        self.assertFalse(result["secondary"]["ok"])
        self.assertEqual(send.call_count, 18)
        self.assertEqual([x["max_ms"] for x in result["rounds"]], [123] * 3)
        for row in result["secondary"]["rounds"]:
            self.assertIsNone(row["max_ms"])
            self.assertEqual(row["errors"], dict(A="doh_unsupported", AAAA="doh_unsupported", HTTPS="doh_unsupported"))

    def test_deduplicates_user_resolvers_by_pair_not_by_address_alone(self):
        settings = dict(router=True, primary="9.9.9.9", primary_host="dns.quad9.net")
        cfg = dict(self.cfg, dns=settings)
        with patch.object(diagnostics, "channel", return_value=(cfg, self.state, 1, "vlmain")), \
                patch.object(diagnostics.dnswire.DoHPool, "warm"), \
                patch.object(diagnostics, "_doh_sample", return_value=(7, None)) as send:
            data = diagnostics.doh_test()
            self.assertTrue(data["ok"])
            self.assertIsNone(data["secondary"])
            self.assertEqual(send.call_count, 9)
            settings["secondary_host"] = "other.example"
            self.assertTrue(diagnostics.doh_test()["secondary"]["ok"])
            self.assertEqual(send.call_count, 27)

    def test_independent_probes_on_eligible_tunnels_and_no_untrusted_addresses_in_report(self):
        wire = diagnostics.dnswire
        with patch.object(wire, "query_upstream", side_effect=[wire.UpstreamError("doh_http"),
                                                               wire.UpstreamError("private")]) as send:
            self.assertFalse(diagnostics.resolver_checks("eth3", self.cfg))
            self.assertFalse(diagnostics.resolver_checks("vlr1b", self.cfg))
            self.assertFalse(diagnostics.resolver_checks("vlmain", {}))
            self.assertFalse(diagnostics.resolver_checks("vlmain", {"dns": {"router": True, "mode": "dot"}}))
            self.assertFalse(diagnostics.resolver_checks("vlmain", {"dns": {"intercept": True, "intercept_target":"router"}}))
            send.assert_not_called()
            result = diagnostics.resolver_checks("vlex1", self.cfg)
            self.assertEqual(send.call_count, 2)
            self.assertEqual([c.args[:2] for c in send.call_args_list], [("vlex1","1.1.1.1"), ("vlex1","9.9.9.9")])
            self.assertIsNot(send.call_args_list[0].kwargs["doh_pool"], send.call_args_list[1].kwargs["doh_pool"])
            for c in send.call_args_list:
                self.assertTrue(c.kwargs["doh_pool"].closed)
                self.assertEqual(wire.question(c.args[3])[0], ((b"example", b"com"), 1, 1))
        self.assertEqual(result["primary"]["error"], "doh_http")
        self.assertEqual(result["secondary"]["error"], "response")
        for value in ("private", "1.1.1.1", "9.9.9.9", "cloudflare", "quad9"):
            self.assertNotIn(value, str(result))

    def test_switch_before_backup_retires_test_without_using_old_route(self):
        target = (self.cfg, self.state, 1, "vlmain")
        changed = (self.cfg, self.state, 2, "vlmain")
        with patch.object(diagnostics, "channel", side_effect=[target] * 8 + [changed]), \
                patch.object(diagnostics.dnswire.DoHPool, "warm") as warm, \
                patch.object(diagnostics, "_doh_sample", return_value=(12, None)) as send:
            with self.assertRaisesRegex(ValueError, "изменились"):
                diagnostics.doh_test()
            self.assertEqual(send.call_count, 9)
            warm.assert_called_once()

    def test_cli_reports_incomplete_measurement(self):
        import ctl
        from io import StringIO
        from contextlib import redirect_stdout
        args = ctl.argument_parser().parse_args(["dns", "--test-doh"])
        with patch("vless.tool_control.request", return_value=dict(ok=False)) as request, \
                redirect_stdout(StringIO()):
            with self.assertRaises(SystemExit) as exc:
                ctl.dispatch(args)
            self.assertEqual(exc.exception.code, 1)
            request.assert_called_once_with("dns-test", {})


    def test_selected_cli_requires_complete_read_only_request(self):
        import ctl
        from io import StringIO
        from contextlib import redirect_stdout
        parser = ctl.argument_parser()
        with patch("vless.tool_control.request", return_value={"ok": True}) as request, \
                patch("vless.config.update_dns") as write, redirect_stdout(StringIO()):
            for args in ("--test-doh --profile 1", "--role main", "--off --profile 1 --role main",
                         "--test-doh --role backup", "--config file --role main --profile primary"):
                with self.assertRaises(ValueError):
                    ctl.dispatch(parser.parse_args(["dns", *args.split()]))
            request.assert_not_called()
            write.assert_not_called()
            ctl.dispatch(parser.parse_args(["dns", "--test-doh", "--profile", "8", "--role", "extra6"]))
            request.assert_called_once_with("dns-test-channel", {"profile": "8", "role": "extra6"})

    def test_restricted_probe_can_only_bind_an_existing_tun_in_the_selected_slot(self):
        wire = diagnostics.dnswire
        socket = diagnostics.socket
        route = wire.ProbeTun("1", "vlr1b", 7)
        with patch.object(socket, "if_nametoindex", return_value=7) as index, \
                patch.object(socket, "socket") as create, patch.object(wire, "remaining", return_value=1):
            for bad in ("vlr1b", wire.ProbeTun("1", "eth0", 7), wire.ProbeTun("2", "vlr1b", 7),
                        wire.ProbeTun("1", "vlmain", 7), wire.ProbeTun("1", "vlr1b", 0)):
                with self.assertRaises(ValueError):
                    wire.bound_socket(bad, "1.1.1.1", 443, socket.SOCK_STREAM, 0)
            for port, kind in ((53, socket.SOCK_DGRAM), (443, socket.SOCK_DGRAM), (853, socket.SOCK_STREAM)):
                with self.assertRaises(ValueError):
                    wire.bound_socket(route, "1.1.1.1", port, kind, 0)
            create.assert_not_called()
            sock = wire.bound_socket(route, "1.1.1.1", 443, socket.SOCK_STREAM, 0)
            sock.setsockopt.assert_called_once_with(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"vlr1b\0")
            sock.bind.assert_called_once_with((diagnostics.chain.layout("1")[1]["vlr1b"], 0))
            sock.connect.assert_called_once_with(("1.1.1.1", 443))
            sock.reset_mock()
            index.side_effect = [7, 8]
            with self.assertRaises(OSError):
                wire.bound_socket(route, "1.1.1.1", 443, socket.SOCK_STREAM, 0)
            sock.connect.assert_not_called()
            sock.close.assert_called_once_with()

    def test_standby_uses_its_own_xray_without_changing_production_dns(self):
        wire = diagnostics.dnswire
        old = wire.TUN_IP.copy()
        control = self.cfg, self.state, 1, "vlmain"
        reserve = self.cfg, dict(self.state, active="vlr1m", pids={"vlr1b": 88}), 2, "vlr1b"
        with patch.object(diagnostics, "channel", side_effect=lambda *a: reserve if len(a) == 2 else control), \
                patch.object(diagnostics.shared, "probe_ref", return_value=None), \
                patch.object(diagnostics.bench, "snapshot", return_value=((88, "1234", 2), 0.1)), \
                patch.object(diagnostics.socket, "if_nametoindex", return_value=9), \
                patch.object(wire.DoHPool, "warm") as warm, \
                patch.object(diagnostics, "_doh_sample", return_value=(17, None)) as measure:
            result = diagnostics.doh_test(profile="1", role="backup")
        self.assertTrue(result["ok"])
        self.assertEqual((result["active"], result["tested"], result["profile"], result["role"]),
                         ("vlmain", "vlr1b", "1", "backup"))
        self.assertFalse(result["profile_active"])
        self.assertEqual(wire.TUN_IP, old)
        self.assertEqual((warm.call_count, measure.call_count), (2, 18))
        self.assertEqual({call.args[0][0] for call in measure.call_args_list}, {wire.ProbeTun("1", "vlr1b", 9)})
        self.assertEqual({call.args[0][1] for call in measure.call_args_list}, {"1.1.1.1", "9.9.9.9"})
        self.assertNotIn("9.9.9.9", str(result))
        pool = wire.DoHPool()
        self.addCleanup(pool.close)
        self.assertTrue(pool._use_http2((wire.ProbeTun("1", "vlr1b", 9), "9.9.9.9", "dns.quad9.net")))

    def test_selected_primary_does_not_mix_two_monitor_snapshots(self):
        old = self.cfg, self.state, 1, "vlmain"
        for state, generation in ((self.state, 2), (dict(self.state, active="vlbackup"), 1)):
            with patch.object(diagnostics, "channel", side_effect=[old, (self.cfg, state, generation, "vlmain")]), \
                    patch.object(diagnostics.dnswire, "DoHPool") as pool:
                with self.assertRaisesRegex(ValueError, "изменились"):
                    diagnostics.doh_test(profile="primary", role="main")
                pool.assert_not_called()

    def test_selected_measurement_refuses_stale_or_unprotected_targets(self):
        state = dict(self.state, active="vlr1m", pids={"vlr1b": 88, "vlr1m": 45})
        control = self.cfg, self.state, 1, "vlmain"
        with patch.object(diagnostics, "channel") as channel, \
                patch.object(diagnostics.shared, "probe_ref", return_value=None), \
                patch.object(diagnostics.bench, "snapshot", return_value=((88, "123", 2), 0.1)) as snap, \
                patch.object(diagnostics.socket, "if_nametoindex", return_value=9), \
                patch.object(diagnostics.dnswire, "DoHPool") as pool:
            for change in (dict(kill_switch=False), dict(wan_until=1), dict(active="eth1"), dict(pbr_ok=False),
                           dict(mtu_test=True), dict(pids={}), dict(pids={"vlr1b": 99})):
                channel.side_effect = [control, (self.cfg, dict(state, **change), 2, "vlr1b")]
                with self.assertRaises(ValueError):
                    diagnostics.doh_test(profile="1", role="backup")
            pool.assert_not_called()
            channel.side_effect = [control, (self.cfg, state, 2, "vlr1b")] * 4
            snap.side_effect = [((88, "123", 2), 0.1)] * 3 + [((88, "124", 2), 0.1)]
            with patch.object(diagnostics, "_doh_sample", return_value=(11, None)) as measure:
                with self.assertRaisesRegex(ValueError, "изменились"):
                    diagnostics.doh_test(profile="1", role="backup")
                self.assertEqual(measure.call_count, 3)
                pool.return_value.close.assert_called_once_with()

    def test_shared_profiles_bind_owner_and_require_matching_generations(self):
        ref = diagnostics.shared.ProbeRef("2", "backup", "backup", "main", "vlmain", 3, 1, 42)
        alias = dict(shared=["backup", "main"])
        with patch.object(diagnostics, "channel", side_effect=[(self.cfg, self.state, 1, "vlmain"),
                          (alias, self.state, 3, "vlmain")] * 4), \
                patch.object(diagnostics.shared, "probe_ref", side_effect=[ref, None, ref._replace(pid=3),
                              ref._replace(owner_generation=7)]), \
                patch.object(diagnostics.chain, "names", return_value=("vlbackup", "vlmain")), \
                patch.object(diagnostics.bench, "snapshot", return_value=((42, "123", 1), 0.1)), \
                patch.object(diagnostics.socket, "if_nametoindex", return_value=7):
            target = diagnostics._selected_doh_target("2", "backup")
            self.assertEqual(target.keys[0][0], diagnostics.dnswire.ProbeTun("primary", "vlmain", 7))
            for _ in range(3):
                with self.assertRaises(ValueError):
                    diagnostics._selected_doh_target("2", "backup")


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
