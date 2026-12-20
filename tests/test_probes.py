import fcntl
import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from vless import bench, chain, config, diagnostics, inspection, monitor, probes, profiles


class ToolScope(unittest.TestCase):
    def test_no_change_when_diagnosing_enabled_wired_segmentation(self):
        report = {"ok": True, "profiles": {}, "system_issues": []}
        with patch.object(inspection.selftest, "report", return_value=report), \
                patch.object(inspection.reports, "wired_lan_check", return_value={"lan_tso": False}), \
                patch.object(inspection.selftest, "explain", return_value="OK"):
            result = inspection.inspect()
            self.assertFalse(result["ok"])
            self.assertEqual(result["first"]["command"], "ethtool -k switch0.1")
            self.assertIn("TSO IPv4", inspection.explain(result))

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for obj, name in ((config, "BASE"), (config, "RUN"), (monitor, "BASE")):
            update = patch.object(obj, name, self.root)
            update.start()
            self.addCleanup(update.stop)
        self.cfg = dict(enabled=True, main="a", backup="b", mtu=1400,
                        standbys=[dict(link="private-link", ip="192.0.2.1", mtu=1350)])
        self.registry = self.root / profiles.REGISTRY
        config.save(self.registry, {"1": self.cfg, "2": self.cfg, "3": dict(self.cfg, enabled=False)})
        self.generation = self.registry.stat().st_mtime_ns
        self.path = self.root / "profile-1" / "state.json"
        self.path.parent.mkdir()
        self.state = dict(generation=self.generation, stamp=time.monotonic(), active="vlr1m",
                          latency={"vlr1m": 10, "vlr1b": 12, "vlr1e1": 15}, pbr_ok=True,
                          mtu_actual={"vlr1m": 1400, "vlr1b": 1400, "vlr1e1": 1350})
        config.save(self.path, self.state)

    def test_dashboard_report_projects_only_known_fields_and_limits_response(self):
        from vless import localization, profile_control
        checks = dict(https_ms=333, https_total_ms=2333, failed_stages=["tls_certificate", "private", "private"],
                      udp_dns=True, doh=False, mtu_ok=True, external_ip=True, address="private",
                      resolvers={"primary":dict(ms=150, error=None, http2=True, address="private"),
                                 "secondary":dict(ms=True, error="private", http2="private"), "private":{}})
        row = dict(enabled=True, active="main", selected_route=True, effective_route=True, binding=True,
                   blackhole=True, guard_ipv4=True, guard_ipv6=True, host="private",
                   diagnosis=dict(channels={role: dict(live=checks) for role in (*chain.ROLES, "private")}))
        findings = [dict(code="doh", profile="1", role="backup", reason="private", command="private")] * 300
        report = dict(ok=False, findings=findings, system_checks=dict(space=True, clock=None, io=False),
                      profiles={s:row for s in (*chain.SLOTS, "private")})
        with patch.object(inspection, "inspect", return_value=report) as query:
            result = inspection.panel_report()
        query.assert_called_once_with(full=True)
        self.assertNotIn("private", json.dumps(result))
        self.assertEqual(len(result["profiles"]), len(chain.SLOTS))
        self.assertEqual(len(result["profiles"]["primary"]["channels"]), len(chain.ROLES))
        sample = result["profiles"]["primary"]["channels"]["main"]
        self.assertEqual((sample["https_ms"], sample["https_total_ms"], sample["failed_stages"]),
                         (333, 2333, ["tls_certificate"]))
        self.assertEqual(sample["resolvers"], {"primary": dict(ms=150, error=None, http2=True),
                                               "secondary": dict(ms=None, error="response", http2=False)})
        self.assertLess(len(profile_control._line({"result":result})), profile_control.LIMIT)
        self.assertEqual([result["count"], len(result["findings"]), result["passed"], result["unknown"]],
                         [300, 12, 1, 1])
        self.assertEqual(result["findings"][0]["command"], "udr-vless probe backup --profile 1")
        self.assertEqual(localization.response(result)["findings"][0]["reason"], "No DNS over HTTPS response on this channel")
        for code in (*inspection.EXPLANATIONS, *inspection.selftest.CAUSES):
            problem = localization.response(inspection._issue(code))
            self.assertNotRegex(problem["reason"], r"[А-Яа-яЁё]", code)
            self.assertNotEqual(problem["reason"], inspection._issue(code)["reason"])

    def test_failed_configured_backup_overrides_healthy_generic_doh_and_primary(self):
        live = dict(https_ms=10, udp_dns=True, doh=True, external_ip=True, mtu_ok=True, resolvers={
            "primary": dict(ms=32, error=None, http2=False), "secondary": dict(ms=None, error="doh_unsupported")})
        profile = dict(enabled=True, active="main", diagnosis={"causes": [], "channels": {"main": {"live": live}}})
        report = dict(ok=True, system_issues=[], profiles={"primary": profile})
        with patch.object(inspection.selftest, "report", return_value=report):
            result = inspection.inspect()
        self.assertFalse(result["ok"])
        self.assertEqual([row["code"] for row in result["findings"]], ["doh_secondary"])
        self.assertEqual(result["first"]["role"], "main")
        with patch.object(inspection.selftest, "explain", return_value=""):
            text = inspection.explain(result)
        self.assertIn("Основной DoH · HTTP/1.1 · 32 мс", text)
        self.assertIn("Резервный DoH · нет поддержки HTTP/2", text)
        self.assertEqual(result["first"]["command"], "udr-vless probe main --profile primary")
        self.assertEqual(set(inspection.DOH_PROBLEMS), set(inspection.diagnostics.DOH_ERRORS))

    def test_dashboard_report_rejects_configuration_changes(self):
        def changed(full=False):
            self.assertTrue(full)
            config.save(self.registry, {})
            return {}
        with patch.object(inspection, "inspect", side_effect=changed), self.assertRaisesRegex(ValueError, "изменился"):
            inspection.panel_report()

    def test_scoped_name_profile_and_actual_mtu(self):
        self.assertEqual(probes.selected("active", "1"), ("main", "vlr1m"))
        self.assertEqual(diagnostics.speed_context("extra1", "1"),
                         (chain.revision(self.cfg), 1350, self.generation))
        for role, slot in (("blah", "1"), ("extra2", "1"), ("main", "3"), ("main", "../")):
            with self.assertRaises(ValueError):
                diagnostics.speed_context(role, slot)
        for field in (dict(mtu_test="1"), dict(generation=0), dict(stamp=-1000), dict(mtu_actual={})):
            config.save(self.path, dict(self.state, **field))
            with self.assertRaises(ValueError):
                diagnostics.speed_context("extra1", "1")

    def test_mtu_blocked_on_missing_path_or_active_change(self):
        for field in (dict(pbr_ok=False), dict(active="vlr1e1"), dict(active="vlr1b"),
                      dict(active="vlmain"), dict(latency={}), dict(active=None)):
            config.save(self.path, dict(self.state, **field))
            with self.assertRaises(ValueError):
                diagnostics.state_for("extra1", self.generation, "1", active="vlr1m")
        with self.assertRaises(ValueError):
            probes.selected("active", "1")

    def test_scoped_override_and_abort_on_failover(self):
        original = self.registry.read_bytes()
        guard = self.root / "mtu-test.json"
        config.save(guard, {"token": "untouched"})
        request = monitor.mtu_request(self.root, "1")
        verified = []

        def accept(role, generation, token, mtu, **parameters):
            self.assertEqual(parameters, dict(active="vlr1m", profile="1"))
            self.assertEqual(config.read(request)["token"], token)
            test, marker = monitor.transient_config(self.cfg, generation, "vlr1m", "1")
            self.assertEqual((chain.mtu_for(test, role), marker), (mtu, token))
            for active, slot in (("vlr1e1", "1"), ("vlr1b", "1"), ("vlr2m", "2"), ("vlmain", "primary")):
                self.assertEqual(monitor.transient_config(self.cfg, generation, active, slot), (self.cfg, None))
            verified.append(mtu)
            row = dict(self.state, mtu_test=token, mtu_actual={"vlr1e1": mtu})
            if len(verified) > 1:
                row["active"] = "vlr1b"
            config.save(self.path, row)
            return row

        with patch.object(config, "resolve", return_value="192.0.2.1"), \
                patch.object(diagnostics, "wait_candidate", side_effect=accept), \
                patch.object(diagnostics, "dns_probe", return_value=True), \
                patch.object(diagnostics, "score", return_value=42) as measure:
            with self.assertRaises(ValueError):
                diagnostics.tune("extra1", profile="1")
            measure.assert_called_once_with("extra1", "192.0.2.1", "1")
        self.assertEqual(verified, [1350, 1280])
        self.assertEqual(guard.read_text().count("untouched"), 1)
        self.assertFalse(request.exists())
        self.assertEqual(original, self.registry.read_bytes())

    def test_prevent_same_slot_trial_and_upgrade_races(self):
        for filename in ("mtu-test-1.lock", "install.lock"):
            with (self.root / filename).open("a") as lock, patch.object(config, "resolve") as resolve:
                fcntl.flock(lock, fcntl.LOCK_EX)
                with self.assertRaises(ValueError):
                    diagnostics.tune("backup", profile="1")
                resolve.assert_not_called()

    def test_same_profile_download_upload_and_target(self):
        with patch.object(bench, "snapshot", return_value=((1, 2, 3), 0)) as snap, \
                patch.object(bench, "run", return_value={"target_ip": "192.0.2.2"}) as run, \
                patch.object(diagnostics, "upload", return_value=5) as upload:
            result = diagnostics.speed("extra1", 2, 32, "1")
        run.assert_called_once_with("extra1", 2, 32, profile="1")
        upload.assert_called_once_with("vlr1e1", "192.0.2.2", 16)
        self.assertTrue(all(call.args == ("vlr1e1",) for call in snap.call_args_list))
        self.assertEqual(result["upload_mbps"], 5)

    def test_ping_reports_https_failures_and_never_switches(self):
        with patch.object(bench, "snapshot", return_value=((1, 2, 3), 0)), \
                patch.object(monitor, "timed_probe", side_effect=[
                    (120, [], 120), (None, ["tls_handshake", "tcp_connect"], 4000),
                    (100, ["http_status"], 110)]) as probe:
            value = probes.ping("extra1", "1")
            self.assertEqual(value["samples_total_ms"], [120, 4000, 110])
            self.assertEqual(value["median_total_ms"], 120)
            self.assertEqual(value["failed_stages"], [[], ["tls_handshake", "tcp_connect"], ["http_status"]])
            self.assertEqual(value["fallbacks"], 1)
            self.assertTrue(all(call.args == ("vlr1e1",) for call in probe.call_args_list))
        self.assertEqual((value["ok"], value["received"], value["median_ms"], value["failed_pct"]),
                         (False, 2, 110, 33.3))
        for n in (False, 0, 11):
            with self.assertRaises(ValueError):
                probes.ping("main", "1", n)

    def test_wan_requires_route_and_explicit_choice(self):
        with patch.object(probes.pbr, "_validate", return_value={"wan": "eth3"}), \
                patch.object(probes.wantrace, "_route_uses_wan", side_effect=[False, True]) as check, \
                patch.object(probes, "_icmp", side_effect=FileNotFoundError), \
                patch.object(probes, "_tcp", return_value=8) as tcp:
            with self.assertRaises(ValueError):
                probes.ping("wan", "1", 1)
            tcp.assert_not_called()
            self.assertEqual(probes.ping("wan", "1", 1)["method"], "tcp_connect")
            tcp.assert_called_once_with("eth3")
            check.assert_called_with("1.1.1.1", "eth3")
            with self.assertRaises(ValueError):
                probes.ping("wan", "3", 1)

    def test_wan_keeps_icmp_samples_separate_from_tcp(self):
        reply = SimpleNamespace(returncode=0, stdout=b"64 bytes from 1.1.1.1: icmp_seq=1 ttl=50 time=13.7 ms")
        missed = SimpleNamespace(returncode=1, stdout=b"100% packet loss, time 0ms")
        with patch.object(probes.pbr, "_validate", return_value={"wan": "eth3"}), \
                patch.object(probes.wantrace, "_route_uses_wan", return_value=True), \
                patch.object(probes.subprocess, "run", side_effect=[reply, missed, reply]) as run, \
                patch.object(probes, "_tcp") as tcp:
            result = probes.ping("wan", "1", 3)
            self.assertEqual(result["method"], "icmp")
            self.assertEqual(result["samples_ms"], [13.7, None, 13.7])
            self.assertNotIn("samples_total_ms", result)
            self.assertFalse(result["ok"])
            self.assertEqual(run.call_args.args[0][-1], "1.1.1.1")
            tcp.assert_not_called()

    def test_ip_is_explicit_and_checks_identity(self):
        with patch.object(bench, "snapshot", return_value=((1, 2, 3), 0)) as snap, \
                patch.object(diagnostics, "external_ip", return_value="192.0.2.12"):
            self.assertEqual(probes.ip("backup", "1")["external_ip"], "192.0.x.x")
            self.assertEqual(probes.ip("backup", "1", True)["external_ip"], "192.0.2.12")
            snap.side_effect = [((1,), 0), ((2,), 0)]
            with self.assertRaises(ValueError):
                probes.ip("backup", "1")

    def test_translate_pins_dns_and_excludes_redirects_and_failures(self):
        good = SimpleNamespace(returncode=0, stdout=b"200 0.1 0.3 0.4 1.2 3200 2")
        redirect = SimpleNamespace(returncode=0, stdout=b"302 0.1 0.3 0.4 1.2 300 2")
        bad = SimpleNamespace(returncode=0, stdout=b"200 0.1 0.3 0.4 nan 300 2")
        with patch.object(bench, "snapshot", return_value=((1, 2, 3), 0)), \
                patch.object(config, "resolve", return_value="8.8.8.8") as resolve, \
                patch.object(probes.subprocess, "run", side_effect=[good, redirect, bad]) as run:
            value = probes.translate("extra1", "1")
        resolve.assert_called_once_with(probes.SITE)
        self.assertEqual((value["received"], value["ok"], value["median"]["total_ms"]), (1, False, 1200))
        self.assertEqual(value["samples"][-1]["error"], "invalid_result")
        for call in run.call_args_list:
            args = call.args[0]
            self.assertEqual(args[args.index("--interface") + 1], "if!vlr1e1")
            self.assertIn("translate.google.com:443:8.8.8.8", args)
            self.assertEqual(args[-1], "https://translate.google.com/")
            self.assertFalse(any(flag in args for flag in ("-L", "-k", "--location", "--insecure")))

    def test_translate_fails_on_local_resolution_or_replaced_process(self):
        with patch.object(bench, "snapshot", side_effect=[((1,), 0), ((1,), 0), ((2,), 0)]), \
                patch.object(config, "resolve", side_effect=["127.0.0.1", "1.1.1.1"]), \
                patch.object(probes, "_page", return_value={}) as page:
            for _ in range(2):
                with self.assertRaises(ValueError):
                    probes.translate("main", "1", 1)
            page.assert_called_once_with("vlr1m", "1.1.1.1")

    def test_translate_comparison_pins_one_address_alternates_and_pairs_only_successes(self):
        def sample(ms):
            if ms is None:
                return dict(ok=False, http=302)
            return dict(ok=True, connect_ms=1, tls_ms=20, first_byte_ms=ms-10, total_ms=ms)
        # AB BA AB BA. One failed B means the 900 ms A is excluded from paired deltas.
        results = [sample(t) for t in (125, 100, None, 900, 110, 150, 100, 105)]
        with patch.object(bench, "snapshot", return_value=((1, 2, self.generation), 0)), \
                patch.object(config, "resolve", return_value="8.8.8.8") as resolve, \
                patch.object(probes, "_page", side_effect=results) as page:
            row = probes.compare_translate("active", "extra1", "1")
        self.assertEqual((row["ok"], row["role"], row["other"], row["pairs"]), (False, "main", "extra1", 3))
        self.assertEqual(row["first_minus_second"], {"first_byte_ms": 5, "total_ms": 5})
        self.assertEqual(row["results"]["main"]["median"]["total_ms"], 117.5)
        self.assertEqual(row["results"]["extra1"]["received"], 3)
        self.assertEqual(row["results"]["extra1"]["samples"][1]["http"], 302)
        resolve.assert_called_once_with(probes.SITE)
        self.assertEqual([x.args for x in page.call_args_list],
                         [("vlr1" + key, "8.8.8.8") for key in ("m","e1","e1","m","m","e1","e1","m")])
        self.assertNotIn("8.8.8.8", json.dumps(row))
        self.assertNotIn("private-link", json.dumps(row))

    def test_translate_comparison_rejects_bad_roles_dns_and_invalidated_pair(self):
        identity = (1, 2, self.generation)
        with patch.object(bench, "snapshot", return_value=(identity, 0)) as snapshot, \
                patch.object(config, "resolve", return_value="127.0.0.1") as resolve, \
                patch.object(probes, "_page", return_value=dict(ok=False, http=302)) as page:
            for args in (("main","main","1"), ("active","main","1"), ("main","wan","1"),
                         ("main","extra3","1"), ("main","backup","3"), ("main","backup","1",0),
                         ("main","backup","1",True), ("main","backup","1",6)):
                with self.subTest(args=args), self.assertRaises(ValueError):
                    probes.compare_translate(*args)
            resolve.assert_not_called()
            with self.assertRaises(ValueError):
                probes.compare_translate("main", "backup", "1")
            page.assert_not_called()
            resolve.return_value = "8.8.8.8"
            row = probes.compare_translate("main", "backup", "1", 1)
            self.assertFalse(row["ok"])
            self.assertIsNone(row["first_minus_second"]["total_ms"])
            self.assertEqual(row["pairs"], 0)
            page.reset_mock()
            snapshot.side_effect = [(identity, 0)] * 5 + [((1, 4, self.generation), 0)]
            with self.assertRaises(ValueError):
                probes.compare_translate("main", "backup", "1")
            self.assertEqual(page.call_count, 1)

    def test_translate_comparison_shared_roles_are_rechecked_before_final_publish(self):
        from vless import shared
        a = shared.ProbeRef("2", "main", "main", "extra1", "vlex1", 4, 17, 91)
        b = shared.ProbeRef("2", "backup", "backup", "main", "vlmain", 4, 17, 92)
        def identity(name):
            return ((91 if name == "vlex1" else 92, 3, 17), 0)
        with patch.object(shared, "probe_ref", side_effect=[a,b] * 3 + [a,b._replace(generation=5)]), \
                patch.object(bench, "snapshot", side_effect=identity), \
                patch.object(config, "resolve", return_value="8.8.8.8"), \
                patch.object(probes, "_page", return_value={"ok": False}) as page:
            with self.assertRaises(ValueError):
                probes.compare_translate("main", "backup", "2", 1)
            self.assertEqual([x.args[0] for x in page.call_args_list], ["vlex1", "vlmain"])

    def test_single_diagnosis_reports_configured_resolvers_in_combined_verdict(self):
        cfg = dict(self.cfg, dns=dict(router=True))
        path = self.root / "config.json"
        config.save(path, cfg)
        generation = path.stat().st_mtime_ns
        state = {"mtu_actual": {"vlmain": 1400}}
        with patch.object(bench, "snapshot", return_value=((1, 2, generation), 0)), \
                patch.object(diagnostics, "channel", return_value=(cfg, state, generation, "vlmain")), \
                patch.object(monitor, "timed_probe", return_value=(123, [], 123)), \
                patch.object(diagnostics, "external_ip", return_value="192.0.2.5"), \
                patch.object(diagnostics, "doh_probe", return_value=True), \
                patch.object(diagnostics, "dns_probe", return_value=True), \
                patch.object(diagnostics, "_timed_doh", side_effect=[(88, None), (None, "tls")]):
            result = diagnostics.diagnose("main")
        self.assertTrue(result["doh"])
        self.assertFalse(diagnostics.probe_ok(result))
        self.assertEqual(result["resolvers"]["primary"]["ms"], 88)
        self.assertEqual(result["resolvers"]["secondary"]["error"], "tls")
        result["resolvers"]["secondary"] = dict(ms=95, error=None, http2=True)
        self.assertTrue(diagnostics.probe_ok(result))
        del result["resolvers"]
        self.assertTrue(diagnostics.probe_ok(result))
        self.assertFalse(diagnostics.probe_ok(dict(result, doh=False)))

    def test_single_live_diagnosis_shows_failed_targets_without_extra_connections(self):
        with patch.object(bench, "snapshot", return_value=((1, 2, self.generation), 0)), \
                patch.object(monitor, "timed_probe", return_value=(None, ["tcp_connect", "http_status"], 2431)) as timed, \
                patch.object(diagnostics, "external_ip", return_value="192.0.2.5"), \
                patch.object(diagnostics, "doh_probe", return_value=True), \
                patch.object(diagnostics, "dns_probe", return_value=True):
            result = diagnostics.diagnose("extra1", "1")
        timed.assert_called_once_with("vlr1e1")
        self.assertIsNone(result["https_ms"])
        self.assertEqual(result["https_total_ms"], 2431)
        self.assertEqual(result["failed_stages"], ["tcp_connect", "http_status"])

    def test_full_report_hides_external_address_and_checks_process(self):
        with patch.object(bench, "snapshot", return_value=((1, 2, self.generation), 0)) as snap, \
                patch.object(monitor, "timed_probe", return_value=(321, ["tls_handshake", "secret"], 2321)), \
                patch.object(diagnostics, "external_ip", return_value="192.0.2.5"), \
                patch.object(diagnostics, "doh_probe", return_value=True), \
                patch.object(diagnostics, "dns_probe", return_value=True):
            result = inspection._live(("1", "extra1"))
            self.assertEqual(result, dict(https_ms=321, https_total_ms=2321, mtu_ok=True, udp_dns=True, doh=True,
                                          failed_stages=["tls_handshake"], external_ip=True))
            self.assertNotIn("192.0.", json.dumps(result))
            snap.side_effect = [((1, 2, self.generation), 0), ((1, 3, self.generation), 0)]
            self.assertEqual(inspection._live(("1", "extra1")), {"error": "channel_state"})

    def test_starting_channels_are_not_probed_or_reported_as_ready(self):
        profile = dict(enabled=True, active="main", diagnosis={
            "causes": [], "channels": {"main": {"status": "up"},
                                       "backup": {"status": "unknown", "startup": "starting"},
                                       "extra1": {"status": "unknown", "startup": "queued"}}})
        report = dict(ok=True, system_issues=[], profiles={"1": profile})
        good = dict(https_ms=10, udp_dns=True, doh=True, external_ip=True, mtu_ok=True)
        with patch.object(inspection.selftest, "report", return_value=report), \
                patch.object(inspection, "system", return_value={}), \
                patch.object(inspection, "_live", return_value=good) as live:
            result = inspection.inspect(True)
        live.assert_called_once_with(("1", "main"))
        self.assertFalse(result["ok"])
        self.assertEqual([(row["role"], row["code"]) for row in result["findings"]],
                         [("backup", "channel_starting"), ("extra1", "channel_starting")])
        self.assertEqual(result["first"]["command"], "udr-vless selftest --full --explain")

    def test_full_checks_only_enabled_channels_and_reports_action(self):
        sample = dict(https_ms=10, udp_dns=False, doh=False, external_ip=True, mtu_ok=False)
        profile = dict(enabled=True, active="main", diagnosis={"causes": [], "channels": {"extra1": {}}})
        report = dict(ok=True, system_issues=[], profiles={"1": profile, "2": dict(profile, enabled=False, diagnosis={"causes": [], "channels": {"main": {}}})})
        with patch.object(inspection.selftest, "report", return_value=report), \
                patch.object(inspection, "system", return_value={"panel": True, "clock": None}), \
                patch.object(inspection, "_live", return_value=sample) as live:
            result = inspection.inspect(True)
            live.assert_called_once_with(("1", "extra1"))
            self.assertFalse(result["ok"])
            self.assertIn("doh", [row["code"] for row in inspection.issues(result)])
            self.assertEqual(result["first"]["command"], "udr-vless probe extra1 --profile 1")
            result["system_issues"] = ["service"]
            self.assertEqual(next(inspection.issues(result))["code"], "service")
