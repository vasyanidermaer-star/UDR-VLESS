import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from vless import config, pbr, selftest

CFG = dict(rail="wgclt1", table=178, mark="0x21660000/0x3ffe0000", wan="eth3")


def firewall(active="vlmain", binding=CFG, active6=None):
    return {(tool, table, chain): [
        ["-m", "comment", "--comment", pbr.firewall_tag(CFG) + "0." + label, *spec.split()]
        for label, spec in specs]
        for tool, table, chain, specs in pbr.firewall_rules(binding, active, active6=active6)}


class SelfTest(unittest.TestCase):
    def test_firewall_rejects_duplicates_late_and_inverted_rules(self):
        snapshot = firewall()
        key = ("iptables", "filter", "FORWARD")
        chain = snapshot[key]
        chain[1][chain[1].index("--ctstate") + 1] = "ESTABLISHED,RELATED"
        self.assertTrue(all(selftest._firewall_checks(CFG, "vlmain", config.NAMES, snapshot).values()))
        chain.append(chain[-1])
        self.assertEqual(selftest.duplicate_rules(CFG, snapshot)["forward_ipv4"], 1)
        self.assertFalse(selftest._firewall_checks(CFG, "vlmain", config.NAMES, snapshot)["forward_ipv4"])
        chain.pop()
        chain.insert(0, ["-j", "ACCEPT"])
        self.assertFalse(selftest._firewall_checks(CFG, "vlmain", config.NAMES, snapshot)["guard_ipv4"])
        chain.pop(0)
        chain[-1].insert(chain[-1].index("--mark"), "!")
        self.assertFalse(selftest._firewall_checks(CFG, "vlmain", config.NAMES, snapshot)["guard_ipv4"])

    def test_dedup_needs_fresh_acknowledgement_from_all_monitors(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "profile-1").mkdir()
            status = {"service_active": True, "ok": True, "profiles": {
                "primary": {"duplicates": {}, "issues": []},
                "1": {"duplicates": {}, "issues": []}, "2": {"detached": True, "issues": []}}}
            with patch.object(selftest, "report", return_value=status), \
                    patch.object(selftest.secrets, "token_hex", return_value="a" * 32):
                self.assertFalse(selftest.dedup(root, root, timeout=0)["ok"])
                for base in (root, root / "profile-1"):
                    token = config.read(base / "repair.json")["token"]
                    config.save(base / "state.json", {"repaired": token})
                self.assertTrue(selftest.dedup(root, root)["ok"])
                self.assertFalse((root / "profile-2").exists())

    def test_tcp_mss_can_follow_dns_guards_and_nat_is_checked_independently(self):
        snapshot = firewall()
        key = ("iptables", "mangle", "FORWARD")
        snapshot[key].insert(0, ["-m", "comment", "--comment", "udr-vless-dns.0." + "a" * 16, "-j", "DROP"])
        snapshot[("iptables", "nat", "POSTROUTING")].pop()
        checks = selftest._firewall_checks(CFG, "vlmain", config.NAMES, snapshot)
        self.assertTrue(checks["tcp_mss"])
        self.assertFalse(checks["masquerade"])
        self.assertTrue(checks["guard_ipv4"])

    @patch.object(pbr, "_run")
    def test_kernel_lookup_requires_our_default_in_expected_table(self, read):
        selected = {"dev": "vlmain", "dst": "default", "table": "178", "protocol": "196", "metric": 5}
        read.return_value = json.dumps([selected])
        self.assertTrue(selftest._lookup(CFG, "vlmain"))
        read.assert_called_once_with("ip", "-j", "-4", "-N", "route", "get", "192.0.2.1",
                                     "mark", "0x21660000", "fibmatch")
        for wrong in ({"table": "254"}, {"dev": "eth3"}, {"protocol": "4"}, {"dst": "192.0.2.1"}):
            read.return_value = json.dumps([dict(selected, **wrong)])
            self.assertFalse(selftest._lookup(CFG, "vlmain"))

    def test_failed_or_stale_route_is_reported_without_creds(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            app = root / "app"
            app.mkdir()
            (app / "VERSION").write_text("1.6.0-rc.5\n")
            primary = root / "config.json"
            config.save(primary, dict(CFG, main="vless://secret-token@private.example"))
            config.save(root / "state.json", dict(generation=primary.stat().st_mtime_ns,
                        active="vlmain", stamp=20, latency={"vlmain": 42, "vlbackup": None},
                        probe_failures={"vlmain": [], "vlbackup": ["tls_certificate", "private.example"]}))
            shell = lambda *args: "Xray 26.11.9 hidden-build-host" if args[-1] == "version" else "active"
            with patch.object(selftest, "command", side_effect=shell), \
                    patch.object(selftest.time, "monotonic", return_value=25), \
                    patch.object(pbr, "detect", return_value=CFG) as detect, \
                    patch.object(pbr, "inspect_defaults", return_value=(True, ["vlmain"])) as defaults, \
                    patch.object(selftest, "_lookup", return_value=True) as lookup, \
                    patch.object(selftest, "_firewall_snapshot", return_value=firewall()):
                result = selftest.report(root, root)
                self.assertTrue(result["ok"])
                self.assertEqual(result["profiles"]["primary"]["active"], "main")
                diagnosis = result["profiles"]["primary"]["diagnosis"]
                self.assertEqual(diagnosis["status"], "degraded")
                self.assertEqual(diagnosis["causes"], ["standby_failed"])
                self.assertEqual(diagnosis["channels"]["backup"],
                                 {"status": "failed", "latency_ms": None, "failed_stages": ["tls_certificate"]})
                explained = selftest.explain(result)
                self.assertIn(selftest.STAGES["tls_certificate"], explained)
                self.assertNotIn("private.example", explained)
                lookup.side_effect = RuntimeError("private.example failed")
                detect.side_effect = RuntimeError("private.example failed")
                drift = selftest.report(root, root)["profiles"]["primary"]
                self.assertEqual(drift["issues"], ["binding", "effective_route"])
                self.assertTrue(drift["guard_ipv4"])
                self.assertNotIn("private.example", json.dumps(drift))
                defaults.return_value = (False, ["vlmain"])
                self.assertFalse(selftest.report(root, root)["ok"])
                (root / "state.json").unlink()
                stale = selftest.report(root, root)["profiles"]["primary"]
                self.assertFalse(stale["monitor"])
                self.assertIsNone(stale["effective_route"])
                self.assertIn("stale_monitor", stale["issues"])
                self.assertEqual(stale["diagnosis"]["channels"]["main"]["status"], "unknown")
        rendered = json.dumps(result)
        for secret in ("secret-token", "private.example", "hidden-build-host", CFG["mark"], CFG["wan"]):
            self.assertNotIn(secret, rendered)

    def test_standby_start_does_not_appear_as_an_outage_or_success(self):
        state = {"generation": 10, "stamp": 20, "active": "vlmain", "pbr_ok": True,
                 "latency": {"vlmain": 42, "vlbackup": None}}
        with patch.object(selftest.time, "monotonic", return_value=25), \
                patch.object(pbr, "detect", return_value=CFG), \
                patch.object(pbr, "inspect_defaults", return_value=(True, ["vlmain"])), \
                patch.object(selftest, "_lookup", return_value=True):
            def check(**changes):
                return selftest._profile(CFG, config.NAMES, dict(state, **changes), True, 10, firewall())

            for source in ("queued", "starting"):
                state["quality"] = {"vlbackup": {"source": source}}
                view = check()
                diagnosis = view["diagnosis"]
                self.assertNotIn("standby_failed", diagnosis["causes"])
                self.assertEqual(diagnosis["channels"]["backup"],
                                 dict(status="unknown", startup=source, latency_ms=None, failed_stages=[]))
                stale = check(stamp=-1000)
                self.assertNotIn("startup", stale["diagnosis"]["channels"]["backup"])
                failed = check(probe_failures={"vlbackup": ["tunnel_setup"]})
                self.assertIn("standby_failed", failed["diagnosis"]["causes"])
            state["quality"] = {"vlmain": {"source": "starting"}}
            active = check(latency={"vlmain": None, "vlbackup": 10})
            self.assertIn("active_probe_failed", active["diagnosis"]["causes"])

    def test_current_monitor_distinguishes_channel_failures_from_pbr_failure(self):
        state = {"generation": 10, "stamp": 20, "active": None, "pbr_ok": False,
                 "latency": {"vlmain": None, "vlbackup": None},
                 "probe_failures": {"vlmain": ["tunnel_setup"], "vlbackup": ["tcp_connect", "http_status"]}}
        with patch.object(selftest.time, "monotonic", return_value=25), \
                patch.object(pbr, "detect", return_value=CFG), \
                patch.object(pbr, "inspect_defaults", return_value=(True, [])):
            view = selftest._profile(CFG, config.NAMES, state, True, 10, firewall(None))
        tree = view["diagnosis"]
        self.assertEqual(tree["status"], "unavailable")
        self.assertEqual(tree["causes"], ["no_active_channel", "pbr_reconcile", "both_channels_failed"])
        self.assertEqual(tree["channels"]["main"]["failed_stages"], ["tunnel_setup"])
        self.assertEqual(tree["channels"]["backup"]["failed_stages"], ["tcp_connect", "http_status"])

    @patch.object(pbr.netfilter, "can_reject", return_value=True)
    def test_vision_response_requires_an_exact_live_firewall(self, available):
        link = "vless://12345678-1234-1234-1234-123456789abc@%s:443?security=tls&sni=example.com&flow=xtls-rprx-vision"
        cfg = dict(CFG, main=link % "192.0.2.2", backup=link % "192.0.2.3")
        state = {"generation": 10, "stamp": 20, "active": "vlmain", "pbr_ok": True,
                 "latency": {"vlmain": 55, "vlbackup": 85}}
        binding = pbr.firewall_policy(cfg, "vlmain")
        with patch.object(selftest.time, "monotonic", return_value=25), \
                patch.object(pbr, "detect", return_value=CFG), \
                patch.object(pbr, "inspect_defaults", return_value=(True, ["vlmain"])), \
                patch.object(selftest, "_lookup", return_value=True):
            view = selftest._profile(cfg, config.NAMES, state, True, 10, firewall(binding=binding))
            self.assertTrue(view["ok"] and view["vision_reject_ipv4"])
            self.assertNotIn("vision_reject_ipv6", view)
            report = dict(version="test", system_issues=[], profiles={"primary":view})
            self.assertIn("UDP/443 из LAN · IPv4 · быстрый отказ включён", selftest.explain(report))
            with patch.object(selftest.ipv6, "effective", return_value=True):
                dual = selftest._profile(dict(cfg, ipv6="route"), config.NAMES,
                        dict(state, ipv6={"active":"vlmain"}), True, 10, firewall(binding=binding, active6="vlmain"))
            self.assertTrue(dual["ok"] and dual["vision_reject_ipv4"] and dual["vision_reject_ipv6"])
            missing = selftest._profile(cfg, config.NAMES, state, True, 10, firewall())
            self.assertFalse(missing["vision_reject_ipv4"])
            self.assertIn("forward_ipv4", missing["issues"])
            during = dict(state, vision_pending=True)
            plain = firewall()
            live = selftest._profile(cfg, config.NAMES, during, True, 10, plain)
            self.assertTrue(live["ok"] and live["guard_ipv4"] and live["vision_pending"])
            self.assertNotIn("vision_reject_ipv4", live)
            plain[("iptables", "filter", "FORWARD")].pop()
            broken = selftest._profile(cfg, config.NAMES, during, True, 10, plain)
            self.assertFalse(broken["ok"])
            self.assertIn("guard_ipv4", broken["issues"])
            available.return_value = False
            fallback = selftest._profile(cfg, config.NAMES, state, True, 10, firewall())
            self.assertTrue(fallback["ok"])
            self.assertFalse(fallback["vision_reject_ipv4"])

    def test_selected_channel_failure_is_visible_during_failover_hold(self):
        state = {"generation": 10, "stamp": 20, "active": "vlmain", "pbr_ok": True,
                 "latency": {"vlmain": None, "vlbackup": 85},
                 "probe_failures": {"vlmain": ["tcp_connect"]}}
        with patch.object(selftest.time, "monotonic", return_value=25), \
                patch.object(pbr, "detect", return_value=CFG), \
                patch.object(pbr, "inspect_defaults", return_value=(True, ["vlmain"])), \
                patch.object(selftest, "_lookup", return_value=True):
            view = selftest._profile(CFG, config.NAMES, state, True, 10, firewall())
        self.assertTrue(view["ok"])
        self.assertEqual(view["diagnosis"]["status"], "degraded")
        self.assertEqual(view["diagnosis"]["causes"], ["active_probe_failed"])
